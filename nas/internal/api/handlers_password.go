package api

import (
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"wrs-nas/internal/config"
	"wrs-nas/internal/pusher"
	"wrs-nas/internal/secure"
)

// handlePassword 密码下发：在线立即反向下发（mTLS）；离线/失败转暂存。
func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	mac := config.NormalizeMAC(r.PathValue("mac"))
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Save     bool   `json:"save_for_hooks"`
		TTLS     int    `json:"ttl_s"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, codeBadParam, "请求体解析失败")
		return
	}
	if body.Password == "" {
		writeErr(w, http.StatusBadRequest, codeBadParam, "密码不能为空")
		return
	}
	if body.Username == "" {
		writeErr(w, http.StatusBadRequest, codeBadParam, "用户名不能为空（主机动态注册，无默认用户名）")
		return
	}
	e := s.reg.Get(mac)
	if e == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机尚未报备")
		return
	}
	defer s.lockLogin(mac)()
	cmdID := newCmdID()
	s.markAttempt(mac, cmdID, body.Save)
	s.queue.Delete(mac)

	// 主机在线：按候选地址顺序 fallback 反向下发（多网卡场景首选可达 IP）
	addrs := e.ListenAddrs()
	if len(addrs) > 0 {
		msg := pusher.PasswordMessage{
			CmdID:    cmdID,
			Username: body.Username,
			Password: body.Password,
			TS:       time.Now().Unix(),
		}
		var lastErr error
		for _, addr := range addrs {
			status, err := s.deliver(mac, e.IdentityKey(), addr, msg)
			if err == nil && status == pusher.AckOK {
				s.NoteCmd(cmdID, "ack_ok", mac)
				writeJSON(w, http.StatusOK, map[string]any{
					"ok": true, "delivery": "delivered", "cmd_id": cmdID,
				})
				return
			}
			if err == nil {
				// 主机已收到但处理失败
				writeErr(w, http.StatusBadGateway, codePushFailed,
					fmt.Sprintf("主机处理失败（ACK 状态码 %d）", status))
				return
			}
			lastErr = err
			log.Printf("下发密码到 %s (%s) 失败（尝试下一候选）: %v", mac, addr, err)
		}
		_ = lastErr
	}

	// 主机离线或连接失败：暂存等待补发
	ttl := body.TTLS
	if ttl <= 0 {
		ttl = s.cfg.PasswordTTLS
	}
	p := s.queue.SetUntil(mac, cmdID, body.Username, []byte(body.Password), time.Now().Add(time.Duration(ttl)*time.Second))
	s.NoteCmd(cmdID, "queued", mac)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"delivery":  "queued",
		"cmd_id":    cmdID,
		"expire_at": p.ExpireAt.UTC().Format(time.RFC3339),
	})
}

// handleStatus 查询密码下发结果。
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	cmdID := r.URL.Query().Get("cmd_id")
	if cmdID == "" {
		writeErr(w, http.StatusBadRequest, codeBadParam, "缺少 cmd_id")
		return
	}
	s.cmdMu.Lock()
	res, ok := s.cmdLog[cmdID]
	s.cmdMu.Unlock()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "cmd_id": cmdID, "result": "not_found",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"cmd_id": cmdID,
		"result": res.Result,
		"time":   res.Time.UTC().Format(time.RFC3339),
	})
}

// flushQueued 主机上线（报备/心跳）后取出暂存密码并补发。
func (s *Server) flushQueued(mac string) {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	defer s.lockLogin(mac)()
	p := s.queue.Take(mac)
	if p == nil {
		return
	}
	if !time.Now().Before(p.ExpireAt) {
		secure.WipeBytes(p.Password)
		s.NoteCmd(p.CmdID, "expired", mac)
		return
	}
	e := s.reg.Get(mac)
	if e == nil {
		s.NoteCmd(p.CmdID, "failed", "主机不存在")
		secure.WipeBytes(p.Password)
		return
	}
	addr, ok := e.ListenAddr()
	if !ok {
		// 仍无可用地址：放回队列
		s.queue.SetUntil(mac, p.CmdID, p.Username, p.Password, p.ExpireAt)
		return
	}
	_ = addr
	defer secure.WipeBytes(p.Password)

	msg := pusher.PasswordMessage{
		CmdID:    p.CmdID,
		Username: p.Username,
		Password: string(p.Password),
		TS:       time.Now().Unix(),
	}
	// 多网卡 fallback：依次尝试所有候选地址
	for _, a := range e.ListenAddrs() {
		status, err := s.deliver(mac, e.IdentityKey(), a, msg)
		if err == nil && status == pusher.AckOK {
			s.NoteCmd(p.CmdID, "ack_ok", mac)
			return
		}
		if err == nil {
			s.NoteCmd(p.CmdID, "failed", fmt.Sprintf("主机 ACK 状态码 %d", status))
			return
		}
		log.Printf("补发密码到 %s 失败（尝试下一候选 %s）: %v", mac, a, err)
	}
	s.NoteCmd(p.CmdID, "failed", "所有候选地址均不可达")
}

func (s *Server) deliver(mac, key, addr string, msg pusher.PasswordMessage) (int, error) {
	client := s.pusher.ForHost(mac, key)
	prior := ""
	if s.shouldTrack(mac, msg.CmdID) {
		prior, _ = client.Probe(addr)
	}
	ack, err := client.SendPassword(addr, msg)
	if err == nil && ack == pusher.AckOK && prior != "" {
		go s.watchLogin(mac, key, addr, msg, prior)
	}
	return ack, err
}
func (s *Server) lockLogin(mac string) func() {
	v, _ := s.loginLocks.LoadOrStore(mac, new(sync.Mutex))
	m := v.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}
