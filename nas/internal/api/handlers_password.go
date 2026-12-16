package api

import (
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"wrs-nas/internal/config"
	"wrs-nas/internal/pusher"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Save     bool   `json:"save_for_hooks"`
	UseSaved bool   `json:"use_saved"`
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	var body loginRequest
	if decodeBody(r, &body) != nil || (body.UseSaved && (body.Save || body.Username != "" || body.Password != "")) {
		writeErr(w, 400, codeBadParam, "登录参数错误")
		return
	}
	if !body.UseSaved && (body.Username == "" || body.Password == "") {
		writeErr(w, 400, codeBadParam, "用户名和密码不能为空")
		return
	}
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	mac := config.NormalizeMAC(r.PathValue("mac"))
	e := s.reg.Get(mac)
	key := e.IdentityKey()
	if key == "" {
		writeErr(w, 404, codeHostNotFound, "主机未绑定")
		return
	}
	defer s.lockLogin(mac)()
	client := s.pusher.ForHost(mac, key)
	for _, addr := range e.ListenAddrs() {
		state, err := client.Probe(addr)
		if err != nil {
			continue
		}
		switch state {
		case "logged_out", "login_failed": // Windows retains the previous failure until a retry.
		case "logged_in":
			writeErr(w, 409, codeBadParam, "Windows 已登录，无需重复登录")
			return
		case "logging_in", "awaiting_provider":
			writeErr(w, 409, codeBadParam, "Windows 正在登录，请稍后再试")
			return
		default:
			writeErr(w, 409, codeBadParam, "无法确认 Windows 登录状态，未发送凭据")
			return
		}
		id, err := s.startLogin(mac, key, addr, body)
		if err != nil {
			if errors.Is(err, errDelivery) {
				writeErr(w, 502, codePushFailed, err.Error())
			} else {
				writeErr(w, 409, codeBadParam, err.Error())
			}
			return
		}
		s.NoteCmd(id, "ack_ok", mac)
		go s.watchLogin(mac, key, addr, id, body)
		writeJSON(w, 200, map[string]any{"ok": true, "delivery": "delivered", "cmd_id": id})
		return
	}
	writeErr(w, 409, codeBadParam, "主机离线或不可达，未发送凭据")
}

var (
	errDelivery  = errors.New("登录凭据下发失败或未收到确认")
	errLoginBusy = errors.New("正在等待上次登录结果，请稍后再试")
)

// Caller holds lockLogin and has probed this exact address. Do not resend on
// another interface after an ambiguous ACK.
func (s *Server) startLogin(mac, key, addr string, req loginRequest) (string, error) {
	p := s.store
	p.Lock()
	if p.attempts[mac] != "" {
		p.Unlock()
		return "", errLoginBusy
	}
	if req.UseSaved {
		cred := p.Credentials[mac]
		if cred.Key != key {
			p.Unlock()
			return "", errors.New("缺少已确认的自动登录凭据")
		}
		req.Username, req.Password = cred.User, cred.Pass
	}
	id := newCmdID()
	p.attempts[mac] = id
	p.Unlock()
	ack, err := s.pusher.ForHost(mac, key).SendPassword(addr, pusher.PasswordMessage{
		CmdID: id, Username: req.Username, Password: req.Password, TS: time.Now().Unix(),
	})
	if err != nil || ack != pusher.AckOK {
		s.endAttempt(mac, id)
		return "", errDelivery
	}
	return id, nil
}

func (s *Server) endAttempt(mac, id string) {
	p := s.store
	p.Lock()
	defer p.Unlock()
	if p.attempts[mac] == id {
		delete(p.attempts, mac)
	}
}

func (s *Server) shouldTrack(mac, id string) bool {
	p := s.store
	p.Lock()
	defer p.Unlock()
	return p.attempts[mac] == id
}

// Only a failure reported after delivery may invalidate the credential used by
// this attempt. Clearing credentials or rebinding the host cancels the attempt.
func (s *Server) invalidateLogin(mac, id string) string {
	p := s.store
	p.Lock()
	defer p.Unlock()
	if p.attempts[mac] != id {
		return "superseded"
	}
	if err := p.change(func(d *privateData) { delete(d.Credentials, mac) }); err != nil {
		log.Printf("清除失效凭据失败: %v", err)
		delete(p.Credentials, mac)
		return "invalidate_failed"
	}
	return "invalidated"
}

func (s *Server) watchLogin(mac, key, addr, id string, req loginRequest) {
	outcome := "login_unconfirmed"
	defer func() {
		s.NoteCmd(id, outcome, mac)
		s.endAttempt(mac, id)
	}()
	client := s.pusher.ForHost(mac, key)
	for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); {
		time.Sleep(2 * time.Second)
		if !s.shouldTrack(mac, id) {
			outcome = "superseded"
			return
		}
		state, err := client.Probe(addr)
		if err != nil {
			continue
		}
		switch state {
		case "logged_out":
			return
		case "login_failed":
			outcome = "login_failed"
			if req.UseSaved {
				outcome = s.invalidateLogin(mac, id)
			}
			return
		case "logged_in":
			outcome = "logged_in"
			if !req.Save {
				return
			}
			p := s.store
			p.Lock()
			defer p.Unlock()
			if p.attempts[mac] != id {
				outcome = "superseded"
				return
			}
			if err := p.change(func(d *privateData) { d.Credentials[mac] = credential{key, req.Username, req.Password} }); err != nil {
				log.Printf("保存自动登录凭据失败: %v", err)
				outcome = "save_failed"
			} else {
				outcome = "saved"
			}
			return
		}
	}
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

func (s *Server) lockLogin(mac string) func() {
	v, _ := s.loginLocks.LoadOrStore(mac, new(sync.Mutex))
	m := v.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}
