package api

import (
	"context"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"wrs-nas/internal/config"
	"wrs-nas/internal/pusher"
	"wrs-nas/internal/wol"
)

const (
	taskHook     = "hook"
	taskWake     = "wake"
	taskShutdown = "shutdown"
)

type task struct {
	Paused bool   `json:"paused"` // Existing schedules default to enabled.
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	MAC    string `json:"mac"`
	Key    string `json:"key"`
	Name   string `json:"name"`
	At     string `json:"at"`
	Days   int    `json:"days"` // bit zero = Sunday
	Last   string `json:"last"`
	Result string `json:"result"`
}

type scheduleOptions struct {
	Online  bool     `json:"online"`
	Hooks   []string `json:"hooks,omitempty"`
	Notice  string   `json:"notice,omitempty"`
	Waiting bool     `json:"waiting,omitempty"`
}

// Probe outside the store lock. A recent heartbeat alone does not guarantee
// the host is still reachable when a schedule is saved.
func (s *Server) scheduleOptions(mac, key string, loadHooks bool) scheduleOptions {
	client := s.pusher.ForHost(mac, key)
	for _, addr := range s.reg.Get(mac).ListenAddrs() {
		state, err := client.Probe(addr)
		if err != nil {
			continue
		}
		if !loadHooks {
			return scheduleOptions{Online: true}
		}
		if state != "logged_in" {
			return scheduleOptions{Online: true, Waiting: true, Notice: "请先登录 Windows，登录后会自动加载 Hook 脚本。"}
		}
		info, err := client.Hooks(addr, "")
		if err != nil {
			return scheduleOptions{Online: true, Notice: "无法读取主机的 Hook 列表，请重试。"}
		}
		if info.Available != nil && !*info.Available {
			if info.Msg != "" {
				return scheduleOptions{Online: true, Notice: info.Msg}
			}
			return scheduleOptions{Online: true, Notice: "当前 Windows 会话无法运行 Hook。"}
		}
		if len(info.Hooks) == 0 {
			return scheduleOptions{Online: true, Notice: "主机尚未配置 Hook 脚本。"}
		}
		return scheduleOptions{Online: true, Hooks: info.Hooks}
	}
	return scheduleOptions{Online: false, Notice: "主机离线或不可达，定时任务仅可查看。"}
}

func (s *Server) schedules(w http.ResponseWriter, r *http.Request) {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	mac := config.NormalizeMAC(r.PathValue("mac"))
	key := s.reg.Get(mac).IdentityKey()
	if key == "" {
		writeErr(w, 404, codeHostNotFound, "主机未绑定")
		return
	}
	clearCredential := r.Method == "DELETE" && r.PathValue("id") == "credential"
	if clearCredential {
		defer s.lockLogin(mac)()
	}
	var t task
	var status struct {
		Paused *bool `json:"paused"`
	}
	if r.Method == "PATCH" {
		if decodeBody(r, &status) != nil || status.Paused == nil {
			writeErr(w, 400, codeBadParam, "请指定任务启停状态")
			return
		}
	}
	if r.Method == "POST" || r.Method == "PUT" {
		if decodeBody(r, &t) != nil {
			writeErr(w, 400, codeBadParam, "参数错误")
			return
		}
		switch t.Kind {
		case "", taskHook:
			t.Kind = taskHook
			if strings.TrimSpace(t.Name) == "" || len(t.Name) > 512 {
				writeErr(w, 400, codeBadParam, "请选择主机提供的 Hook 脚本")
				return
			}
		case taskWake, taskShutdown:
			t.Name = ""
		default:
			writeErr(w, 400, codeBadParam, "未知的任务类型")
			return
		}
		_, err := time.Parse("15:04", t.At)
		if err != nil || len(t.At) != 5 || t.Days < 1 || t.Days > 127 {
			writeErr(w, 400, codeBadParam, "请选择执行时间和星期")
			return
		}
		t.ID, t.Key, t.MAC, t.Last, t.Result = newCmdID(), key, mac, "", ""
	}
	var options scheduleOptions
	if !clearCredential {
		loadHooks := t.Kind == taskHook || (status.Paused != nil && !*status.Paused) || (r.Method == "GET" && r.URL.Query().Get("hooks") == "1")
		options = s.scheduleOptions(mac, key, loadHooks)
		if !options.Online && r.Method != "GET" {
			writeErr(w, 409, codeHostOffline, options.Notice)
			return
		}
	}
	p := s.store
	p.Lock()
	defer p.Unlock()
	var err error
	switch r.Method {
	case "POST", "PUT", "PATCH":
		if r.Method != "POST" {
			old, ok := p.Tasks[r.PathValue("id")]
			if !ok || old.MAC != mac || old.Key != key {
				writeErr(w, 404, codeBadParam, "任务不存在")
				return
			}
			if old.Result == pending {
				writeErr(w, 409, codeBadParam, "任务正在执行，请稍后修改")
				return
			}
			if r.Method == "PATCH" {
				t = old
				t.Paused = *status.Paused
			} else {
				t.ID, t.Last, t.Result, t.Paused = old.ID, old.Last, old.Result, old.Paused
			}
		}
		// Pausing remains possible when an online host no longer has the script.
		if t.Kind == taskHook && (r.Method != "PATCH" || !t.Paused) && !slices.Contains(options.Hooks, t.Name) {
			notice := options.Notice
			if notice == "" {
				notice = "该脚本已不在主机的 Hook 列表中，请重新选择。"
			}
			writeErr(w, 409, codeBadParam, notice)
			return
		}
		for _, v := range p.Tasks {
			if v.ID == t.ID || v.Paused || t.Paused {
				continue
			}
			if v.MAC != mac || v.At != t.At || v.Days&t.Days == 0 {
				continue
			}
			if v.Kind == t.Kind && v.Name == t.Name {
				writeErr(w, 409, codeBadParam, "该时间已有相同任务")
				return
			}
			if v.Kind == taskShutdown || t.Kind == taskShutdown {
				writeErr(w, 409, codeBadParam, "关机不能与其他任务安排在同一分钟")
				return
			}
		}
		err = p.change(func(d *privateData) { d.Tasks[t.ID] = t })
	case "DELETE":
		id := r.PathValue("id")
		if id == "credential" {
			delete(p.attempts, mac)
			err = p.change(func(d *privateData) { delete(d.Credentials, mac) })
		} else if p.Tasks[id].MAC == mac {
			err = p.change(func(d *privateData) { delete(d.Tasks, id) })
		} else {
			writeErr(w, 404, codeBadParam, "任务不存在")
			return
		}
	}
	if err != nil {
		writeErr(w, 500, codeBadParam, "保存失败")
		return
	}
	list := []task{}
	for _, v := range p.Tasks {
		if v.MAC == mac && v.Key == key {
			v.Key = ""
			list = append(list, v)
		}
	}
	slices.SortFunc(list, func(a, b task) int { return strings.Compare(a.At+a.Name, b.At+b.Name) })
	writeJSON(w, 200, struct {
		scheduleOptions
		Tasks []task `json:"tasks"`
		Ready bool   `json:"ready"`
	}{options, list, p.Credentials[mac].Key == key})
}

var beijing = time.FixedZone("UTC+8", 8*3600)

const pending = "执行中"

func (s *Server) scheduleLoop(ctx context.Context) {
	for {
		now := time.Now()
		s.tick(ctx, now.In(beijing))
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(now.Truncate(time.Minute).Add(time.Minute))):
		}
	}
}

func (s *Server) tick(ctx context.Context, now time.Time) {
	p := s.store
	p.Lock()
	defer p.Unlock()
	stamp := now.Format("2006-01-02 15:04")
	groups := map[string][]task{}
	for _, v := range p.Tasks {
		if !v.Paused && v.At == stamp[11:] && v.Days&(1<<now.Weekday()) != 0 && v.Last != stamp {
			v.Last, v.Result = stamp, pending
			if p.busy[v.MAC] {
				v.Result = "跳过，上一批任务仍在执行"
			}
			groups[v.MAC] = append(groups[v.MAC], v)
		}
	}
	if len(groups) == 0 {
		return
	}
	if err := p.change(func(d *privateData) {
		for _, group := range groups {
			for _, v := range group {
				d.Tasks[v.ID] = v
			}
		}
	}); err != nil {
		log.Printf("记录定时任务失败: %v", err)
		return
	}
	for mac, group := range groups {
		if !p.busy[mac] {
			p.busy[mac] = true
			go s.runGroup(ctx, mac, group)
		}
	}
}

func (s *Server) runGroup(ctx context.Context, mac string, group []task) {
	p := s.store
	defer func() { p.Lock(); delete(p.busy, mac); p.Unlock() }()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	loginID, woke := "", false
	defer func() {
		if loginID != "" {
			s.endAttempt(mac, loginID)
		}
	}()
	for {
		if ctx.Err() != nil {
			s.finish(group, "等待主机或登录超时，或服务已停止")
			return
		}
		s.identityMu.RLock()
		result := s.step(ctx, mac, group, &loginID, &woke)
		s.identityMu.RUnlock()
		if result != "" {
			s.finish(group, result)
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}
func (s *Server) finish(group []task, result string) {
	p := s.store
	p.Lock()
	defer p.Unlock()
	if err := p.change(func(d *privateData) {
		for _, v := range group {
			if old, ok := d.Tasks[v.ID]; ok && old.Last == v.Last && old.Result == pending {
				old.Result = result
				d.Tasks[v.ID] = old
			}
		}
	}); err != nil {
		log.Printf("记录定时任务结果失败: %v", err)
	}
}

func (p *privateStore) active(t task) bool {
	p.Lock()
	defer p.Unlock()
	return p.Tasks[t.ID].Result == pending
}

// Each pass holds the host identity lock only during the probe and actions.
func (s *Server) step(ctx context.Context, mac string, group []task, loginID *string, woke *bool) string {
	p := s.store
	if !slices.ContainsFunc(group, p.active) {
		return "已取消"
	}
	e := s.reg.Get(mac)
	key := group[0].Key
	if e == nil || key == "" || e.IdentityKey() != key {
		return "主机绑定已变化"
	}
	defer s.lockLogin(mac)()
	client := s.pusher.ForHost(mac, key)
	addrs := e.ListenAddrs()
	shutdown := group[0].Kind == taskShutdown
	for _, addr := range addrs {
		if ctx.Err() != nil {
			return ""
		}
		state, err := client.Probe(addr)
		if err != nil {
			continue
		}
		if ctx.Err() != nil {
			return ""
		}
		if shutdown {
			if !p.active(group[0]) {
				return "已取消"
			}
			ack, err := client.SendShutdown(addr, pusher.ShutdownMessage{CmdID: newCmdID(), TS: time.Now().Unix()})
			if err != nil || ack != pusher.AckOK {
				return "关机失败或未收到确认"
			}
			return "关机命令已送达"
		}
		// Wake and Hook tasks may share a probe, but only Hooks require a session.
		for _, t := range group {
			if t.Kind == taskWake && p.active(t) {
				result := "主机已在线"
				if *woke {
					result = "已唤醒并确认在线"
				}
				if len(group) == 1 {
					return result
				}
				s.finish([]task{t}, result)
			}
		}
		if !slices.ContainsFunc(group, func(t task) bool { return t.Kind == taskHook && p.active(t) }) {
			return "已取消"
		}
		if *loginID != "" && !s.shouldTrack(mac, *loginID) {
			return "登录已取消"
		}
		switch state {
		case "logged_in":
			info, err := client.Hooks(addr, "")
			if err != nil {
				return "无法读取 Hook 列表"
			}
			if info.Available != nil && !*info.Available {
				if info.Reason == "no_session" {
					return ""
				}
				return "Windows 会话无法运行 Hook"
			}
			for _, t := range group {
				if t.Kind != taskHook || !p.active(t) || ctx.Err() != nil {
					continue
				}
				result := "Hook 不在主机列表中"
				if slices.Contains(info.Hooks, t.Name) {
					if _, err := client.Hooks(addr, t.Name); err == nil {
						result = "已启动"
					} else {
						result = "启动失败或未收到确认"
					}
				}
				s.finish([]task{t}, result)
			}
			return "等待超时"
		case "login_failed", "logged_out":
			if *loginID != "" {
				if state == "logged_out" {
					return "未能确认 Windows 登录结果"
				}
				switch s.invalidateLogin(mac, *loginID) {
				case "invalidated":
					return "Windows 登录失败，已清除失效凭据"
				case "invalidate_failed":
					return "Windows 登录失败，清除凭据未能写入磁盘"
				default:
					return "登录已取消"
				}
			}
			id, err := s.startLogin(mac, key, addr, loginRequest{UseSaved: true})
			if err == errLoginBusy {
				return ""
			}
			if err != nil {
				return err.Error()
			}
			*loginID = id
		case "unknown":
			return "Windows 登录状态未知"
		}
		return ""
	}
	if shutdown {
		return "主机离线或不可达，未发送关机命令"
	}
	if !*woke && *loginID == "" && ctx.Err() == nil && slices.ContainsFunc(group, p.active) {
		packet, err := wol.BuildMagicPacket(mac)
		if err != nil || s.sendMagic(packet) != nil {
			return "唤醒失败"
		}
		*woke = true
	}
	return ""
}
