package api

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"wrs-nas/internal/config"
	"wrs-nas/internal/pusher"
	"wrs-nas/internal/registry"
	"wrs-nas/internal/wol"
)

// registerBody 主机报备请求体。
type registerBody struct {
	RDPFingerprint string               `json:"rdp_sha256"`
	Protocol       int                  `json:"protocol"`
	MAC            string               `json:"mac"`
	Host           registry.HostInfo    `json:"host"`
	Network        registry.NetworkInfo `json:"network"`
}

// handleRegister 主机报备（mTLS）：证书 CN 即主机身份，动态建档驻留内存。
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	certMAC, err := s.requireHostCert(r)
	if err != nil {
		writeErr(w, http.StatusForbidden, codeInvalidCert, err.Error())
		return
	}
	var body registerBody
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, codeBadParam, "请求体解析失败: "+err.Error())
		return
	}
	// 请求体 MAC 与证书 CN 必须一致（缺省时以证书为准）
	if body.MAC != "" && config.NormalizeMAC(body.MAC) != certMAC {
		writeErr(w, http.StatusForbidden, codeInvalidCert, "请求体 MAC 与证书身份不一致")
		return
	}
	var endpoint registry.DesktopEndpoint
	// The peer is an address hint; registry.Register resolves it against the host adapter.
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && peer.Addr().Unmap().IsPrivate() {
		endpoint.Address = peer.Addr().Unmap().String()
	}
	if body.RDPFingerprint != "" {
		pin, err := config.NormalizeFingerprint(body.RDPFingerprint)
		if err != nil {
			writeErr(w, 400, codeBadParam, "RDP 证书指纹格式无效")
			return
		}
		endpoint.Fingerprint = pin
	}
	previous := s.reg.Get(certMAC).DesktopEndpoint()
	if err := s.reg.Register(certMAC, registry.RegisterRequest{
		Desktop: endpoint,
		Host:    body.Host,
		Network: body.Network,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, codeBadParam, err.Error())
		return
	}
	if previous != s.reg.Get(certMAC).DesktopEndpoint() {
		s.desktopEndpointChanged(certMAC)
	}
	if err := s.saveStateLocked(s.reg.Snapshot()); err != nil {
		writeErr(w, 500, codeBadParam, "报备状态保存失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"heartbeat_interval_s": s.cfg.HeartbeatIntervalS,
		"server_time":          timeNowRFC3339(),
	})
}

// handleHeartbeat 心跳（mTLS）：证书 CN 与路径 MAC 必须一致。
func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	certMAC, err := s.requireHostCert(r)
	if err != nil {
		writeErr(w, http.StatusForbidden, codeInvalidCert, err.Error())
		return
	}
	pathMAC := config.NormalizeMAC(r.PathValue("mac"))
	if pathMAC != certMAC {
		writeErr(w, http.StatusForbidden, codeInvalidCert, "路径 MAC 与证书身份不一致")
		return
	}
	if err := s.reg.Heartbeat(pathMAC); err != nil {
		writeErr(w, http.StatusForbidden, codeHostNotFound, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleHostUpdate(w http.ResponseWriter, r *http.Request) {
	start := r.Method == http.MethodPost
	if start && r.Header.Get("X-WRS-Update") != "1" {
		writeErr(w, http.StatusForbidden, codeBadParam, "需要更新请求头")
		return
	}
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	mac := config.NormalizeMAC(r.PathValue("mac"))
	host := s.reg.Get(mac)
	if host == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机尚未报备")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	client := s.pusher.ForHost(mac, host.IdentityKey())
	for _, addr := range host.ListenAddrs() {
		if err := client.Ping(addr); err != nil {
			continue
		}
		result, err := client.HostUpdate(addr, start)
		if err != nil {
			writeErr(w, http.StatusBadGateway, codePushFailed, "请确认 Windows 服务支持网页更新："+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	writeErr(w, http.StatusServiceUnavailable, codeHostOffline, "无法连接 Windows 服务")
}

func (s *Server) handleHooks(w http.ResponseWriter, r *http.Request) {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	mac := config.NormalizeMAC(r.PathValue("mac"))
	host := s.reg.Get(mac)
	if host == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机尚未报备")
		return
	}
	var input struct {
		Name string `json:"name"`
	}
	if r.Method == http.MethodPost && (decodeBody(r, &input) != nil || input.Name == "") {
		writeErr(w, http.StatusBadRequest, codeBadParam, "缺少 Hook 名称")
		return
	}
	client := s.pusher.ForHost(mac, host.IdentityKey())
	for _, addr := range host.ListenAddrs() {
		if input.Name != "" {
			// Probe before dispatch. Never replay a launch after an ambiguous response.
			if err := client.Ping(addr); err != nil {
				continue
			}
		}
		result, err := client.Hooks(addr, input.Name)
		if err == nil {
			writeJSON(w, http.StatusOK, result)
			return
		}
		if input.Name != "" {
			writeErr(w, http.StatusBadGateway, codePushFailed, err.Error())
			return
		}
	}
	writeErr(w, http.StatusBadGateway, codePushFailed, "无法访问 Windows Hook 接口")
}

// handleShutdown 下发关机/重启命令（Basic Auth）。下发成功后不自动改状态——
// 由前端「刷新」主动探测确认结果（主机无回应即已关机）。
// 多网卡场景：按候选地址顺序 fallback（首选可达 IP 优先）。
func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	e := s.reg.Get(mac)
	if e == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机尚未报备")
		return
	}
	addrs := e.ListenAddrs()
	if len(addrs) == 0 {
		writeErr(w, http.StatusConflict, codeHostOffline, "主机当前离线")
		return
	}
	var body struct {
		Reboot bool `json:"reboot"`
	}
	_ = decodeBody(r, &body)
	cmdID := newCmdID()
	msg := pusher.ShutdownMessage{CmdID: cmdID, Reboot: body.Reboot, TS: time.Now().Unix()}

	var lastErr error
	for _, addr := range addrs {
		status, err := s.pusher.ForHost(mac, e.IdentityKey()).SendShutdown(addr, msg)
		if err == nil && status == pusher.AckOK {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "cmd_id": cmdID,
				"msg": "关机命令已送达，点击「刷新」确认结果（主机无回应即已关机）",
			})
			return
		}
		if err == nil {
			// 主机已收到但处理失败：不 fallback（重复发送无意义）
			writeErr(w, http.StatusBadGateway, codePushFailed,
				fmt.Sprintf("主机处理失败（ACK 状态码 %d）", status))
			return
		}
		lastErr = err
		log.Printf("关机命令经 %s 下发失败（尝试下一候选）: %v", addr, err)
	}
	writeErr(w, http.StatusBadGateway, codePushFailed,
		fmt.Sprintf("所有候选地址均不可达: %v", lastErr))
}

// handleStop 下发服务急停命令（Basic Auth）。服务收到后整个进程正常退出
// （SCM 正常停止，不触发失败重启），监听端口关闭，主机随即离线。
// 多网卡场景：按候选地址顺序 fallback（首选可达 IP 优先）。
func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	e := s.reg.Get(mac)
	if e == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机尚未报备")
		return
	}
	addrs := e.ListenAddrs()
	if len(addrs) == 0 {
		writeErr(w, http.StatusConflict, codeHostOffline, "主机当前离线")
		return
	}
	cmdID := newCmdID()
	msg := pusher.StopMessage{CmdID: cmdID, TS: time.Now().Unix()}

	var lastErr error
	for _, addr := range addrs {
		status, err := s.pusher.ForHost(mac, e.IdentityKey()).SendStop(addr, msg)
		if err == nil && status == pusher.AckOK {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "cmd_id": cmdID,
				"msg": "服务已急停（进程整体退出），主机将离线；恢复需重启主机或在主机本机启动服务",
			})
			return
		}
		if err == nil {
			writeErr(w, http.StatusBadGateway, codePushFailed,
				fmt.Sprintf("主机处理失败（ACK 状态码 %d）", status))
			return
		}
		lastErr = err
		log.Printf("急停命令经 %s 下发失败（尝试下一候选）: %v", addr, err)
	}
	writeErr(w, http.StatusBadGateway, codePushFailed,
		fmt.Sprintf("所有候选地址均不可达: %v", lastErr))
}

// handleRefreshHost 主动探测单台主机（Basic Auth）：
// 并行 ping 全部候选 IP，第一个可达的设为"首选 IP"并置 online；全不可达 → offline。
// 解决主机多网卡（虚拟网卡/VPN）上报多个 IP 时选错地址的问题。
func (s *Server) handleRefreshHost(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	e := s.reg.Get(mac)
	if e == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机尚未报备")
		return
	}
	addrs := e.ListenAddrs()
	if len(addrs) == 0 {
		// 无监听地址（未报备过 IP/端口）→ 直接置离线
		_ = s.reg.MarkOffline(mac)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "offline", "probed": false})
		return
	}

	// 优先直接用记忆的可达 IP（上次探测/下发确认过的），命中即返回，不从头探测
	if pref := e.PreferredIPValue(); pref != "" {
		prefAddr := net.JoinHostPort(pref, strconv.Itoa(e.ListenPortValue()))
		if loginState, err := s.pusher.ForHost(mac, e.IdentityKey()).Probe(prefAddr); err == nil {
			_ = s.reg.Heartbeat(mac)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "state": "online", "probed": true, "reachable_ip": pref, "login_state": loginState,
			})
			return
		}
		log.Printf("记忆 IP %s 探测失败（%s），回退全量探测", pref, mac)
	}

	// 并行探测：任一 IP 可达即在线（同时确定首选 IP）
	type probeResult struct {
		ip         string
		loginState string
	}
	reachable := make(chan probeResult, len(addrs))
	var wg sync.WaitGroup
	for _, addr := range addrs {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			if loginState, err := s.pusher.ForHost(mac, e.IdentityKey()).Probe(addr); err == nil {
				host, _, _ := net.SplitHostPort(addr)
				select {
				case reachable <- probeResult{ip: host, loginState: loginState}:
				default:
				}
			}
		}(addr)
	}
	wg.Wait()
	close(reachable)

	if res, ok := <-reachable; ok {
		e.SetPreferredIP(res.ip)
		_ = s.reg.Heartbeat(mac)
		log.Printf("探测 %s 成功（首选 IP %s）", mac, res.ip)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "state": "online", "probed": true, "reachable_ip": res.ip, "login_state": res.loginState,
		})
		return
	}

	// 全部不可达：置离线（可能已关机）
	_ = s.reg.MarkOffline(mac)
	log.Printf("探测 %s 全部候选 IP 不可达（视为离线）", mac)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "offline", "probed": true})
}

// handleDeleteHost 主动删除主机记录（前端管理操作）。
func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	mac := config.NormalizeMAC(r.PathValue("mac"))
	if s.reg.Get(mac) == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机不存在")
		return
	}
	entries := s.reg.Snapshot()
	kept := entries[:0]
	for _, entry := range entries {
		if entry.MAC != mac {
			kept = append(kept, entry)
		}
	}
	p := s.store
	p.Lock()
	delete(p.attempts, mac)
	err := p.change(func(d *privateData) {
		delete(d.Credentials, mac)
		for id, t := range d.Tasks {
			if t.MAC == mac {
				delete(d.Tasks, id)
			}
		}
	})
	p.Unlock()
	if err != nil {
		writeErr(w, 500, codeBadParam, "清除定时任务失败")
		return
	}
	if err := s.saveStateLocked(kept); err != nil {
		writeErr(w, http.StatusInternalServerError, codeBadParam, "删除绑定未能保存")
		return
	}
	s.loginLocks.Delete(mac)
	s.reg.Remove(mac)
	s.closeDesktops(mac)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleListHosts 主机列表（动态注册的主机）。
func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	user, _, _ := r.BasicAuth()
	hosts := s.reg.View()
	available := make(map[string]bool)
	ready := make(map[string]bool)
	for _, h := range hosts {
		key := s.reg.Get(h.MAC).IdentityKey()
		s.store.Lock()
		ready[h.MAC] = key != "" && s.store.Credentials[h.MAC].Key == key
		s.store.Unlock()
		if s.desktopAllowed(h.MAC, user) {
			available[h.MAC] = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user, "hosts": hosts, "desktop_hosts": available, "credential_hosts": ready})
}

// handleWake 发送 WOL 亮机命令。
// MAC 用于魔术包载荷，发送目标为局域网广播。
func (s *Server) handleWake(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	if mac == "" {
		writeErr(w, http.StatusBadRequest, codeBadParam, "MAC 不能为空")
		return
	}
	packet, err := wol.BuildMagicPacket(mac)
	if err != nil {
		writeErr(w, http.StatusBadRequest, codeBadParam, err.Error())
		return
	}
	if err := s.sendWake(mac, packet); err != nil {
		writeErr(w, http.StatusInternalServerError, codeBadParam, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "pending_online"})
}

func (s *Server) sendWake(mac string, packet []byte) error {
	if err := wol.Send(packet); err != nil {
		return err
	}
	return s.reg.SetPendingOnline(mac)
}
