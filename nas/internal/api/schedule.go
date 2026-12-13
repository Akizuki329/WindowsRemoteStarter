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

func (s *Server) schedules(w http.ResponseWriter, r *http.Request) {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	mac := config.NormalizeMAC(r.PathValue("mac"))
	key := s.reg.Get(mac).IdentityKey()
	if key == "" {
		writeErr(w, 404, codeHostNotFound, "主机未绑定")
		return
	}
	var t task
	if r.Method == "POST" {
		if decodeBody(r, &t) != nil {
			writeErr(w, 400, codeBadParam, "参数错误")
			return
		}
		switch t.Kind {
		case "", taskHook:
			t.Kind = taskHook
			t.Name = strings.TrimSpace(t.Name)
			if t.Name == "" || len(t.Name) > 512 {
				writeErr(w, 400, codeBadParam, "请填写有效的 Hook 名称")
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
	p := s.store
	p.Lock()
	defer p.Unlock()
	var err error
	switch r.Method {
	case "POST":
		for _, v := range p.Tasks {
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
	writeJSON(w, 200, map[string]any{"tasks": list, "ready": p.Credentials[mac].Key == key})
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
		if v.At == stamp[11:] && v.Days&(1<<now.Weekday()) != 0 && v.Last != stamp {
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
	sent, woke := false, false
	for {
		if ctx.Err() != nil {
			s.finish(group, "等待主机或登录超时，或服务已停止")
			return
		}
		s.identityMu.RLock()
		result := s.step(ctx, mac, group, &sent, &woke)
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
func (s *Server) step(ctx context.Context, mac string, group []task, sent, woke *bool) string {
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
			if *sent {
				return "Windows 登录失败"
			}
			p.Lock()
			cred := p.Credentials[mac]
			p.Unlock()
			if s.queue.Has(mac) {
				return ""
			}
			if cred.Key != key {
				return "缺少已确认的自动登录凭据"
			}
			*sent = true
			ack, err := client.SendPassword(addr, pusher.PasswordMessage{CmdID: newCmdID(), Username: cred.User, Password: cred.Pass, TS: time.Now().Unix()})
			if err != nil || ack != pusher.AckOK {
				return "登录凭据下发失败"
			}
		case "unknown":
			return "Windows 登录状态未知"
		}
		return ""
	}
	if shutdown {
		return "主机离线或不可达，未发送关机命令"
	}
	if !*woke && !*sent && ctx.Err() == nil && slices.ContainsFunc(group, p.active) {
		packet, err := wol.BuildMagicPacket(mac)
		if err != nil || s.sendMagic(packet) != nil {
			return "唤醒失败"
		}
		*woke = true
	}
	return ""
}

func (s *Server) markAttempt(mac, id string, save bool) {
	p := s.store
	p.Lock()
	defer p.Unlock()
	if save {
		p.attempts[mac] = id
	} else {
		delete(p.attempts, mac)
	}
}

func (s *Server) shouldTrack(mac, id string) bool {
	p := s.store
	p.Lock()
	defer p.Unlock()
	return p.attempts[mac] == id
}

// ACK only confirms delivery. Require an observed transition into a session.
func (s *Server) watchLogin(mac, key, addr string, msg pusher.PasswordMessage, prior string) {
	if !s.shouldTrack(mac, msg.CmdID) {
		return
	}
	defer func() {
		p := s.store
		p.Lock()
		defer p.Unlock()
		if p.attempts[mac] == msg.CmdID {
			delete(p.attempts, mac)
		}
	}()
	if prior != "logged_out" && prior != "login_failed" {
		return
	}
	client := s.pusher.ForHost(mac, key)
	for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); {
		time.Sleep(2 * time.Second)
		if !s.shouldTrack(mac, msg.CmdID) {
			return
		}
		state, err := client.Probe(addr)
		if err != nil {
			continue
		}
		if state == "login_failed" || state == "logged_out" {
			return
		}
		if state == "logged_in" {
			p := s.store
			p.Lock()
			defer p.Unlock()
			if p.attempts[mac] == msg.CmdID {
				if err := p.change(func(d *privateData) { d.Credentials[mac] = credential{key, msg.Username, msg.Password} }); err != nil {
					log.Printf("保存自动登录凭据失败: %v", err)
				}
			}
			return
		}
	}
}
