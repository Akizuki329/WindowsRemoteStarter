package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"

	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"wrs-nas/internal/config"
	"wrs-nas/internal/desktop"
	"wrs-nas/internal/registry"
	"wrs-nas/internal/wol"
)

type desktopSessions struct {
	sync.Mutex
	sessions map[string]*desktopSession
}

type desktopSession struct {
	ID                              string    `json:"id"`
	State                           string    `json:"state"`
	Error                           string    `json:"error,omitempty"`
	Deadline                        time.Time `json:"deadline,omitzero"`
	JoinedAt                        time.Time `json:"handshake_at,omitzero"`
	FirstFrameAt                    time.Time `json:"first_frame_at,omitzero"`
	user, mac, identity, key, token string
	target                          registry.DesktopEndpoint
	ctx                             context.Context
	cancel                          context.CancelFunc
	timer                           *time.Timer
	credentials                     desktop.Credentials
	width, height                   int
}

func (s *Server) desktopAllowed(mac, user string) bool {
	if s.reg.Get(mac).IdentityKey() == "" {
		return false
	}
	override, ok := s.cfg.Desktop.Hosts[mac]
	return !ok || slices.Contains(override.Users, user)
}
func (s *Server) desktopRoutes(m *http.ServeMux) {
	const path = "/api/v1/desktop/sessions/{id}"
	for pattern, h := range map[string]http.HandlerFunc{
		"POST /api/v1/hosts/{mac}/desktop/sessions": s.createDesktop,
		"GET " + path:               s.sessionDesktop,
		"DELETE " + path:            s.sessionDesktop,
		"POST " + path + "/connect": s.connectDesktop,
	} {
		m.Handle(pattern, s.basicAuth(h))
	}
	m.HandleFunc("GET "+path+"/tunnel", s.tunnelDesktop)
}

func sameDesktopOrigin(r *http.Request) bool {
	return r.TLS != nil && r.Header.Get("Origin") == "https://"+r.Host
}
func desktopInput(w http.ResponseWriter, r *http.Request, v any) bool {
	if !sameDesktopOrigin(r) {
		writeErr(w, 403, codeBadParam, "需要同源请求")
		return false
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		writeErr(w, 415, codeBadParam, "需要 JSON")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		writeErr(w, 400, codeBadParam, "请求格式错误")
		return false
	}
	return true
}

func (s *Server) finishDesktopLocked(x *desktopSession, state, reason string) {
	if x.State == "closed" || x.State == "failed" {
		return
	}
	x.cancel()
	x.credentials = desktop.Credentials{}
	x.token = ""
	x.State, x.Error = state, reason
	if x.timer != nil {
		x.timer.Stop()
	}
	x.Deadline = time.Now().Add(30 * time.Second)
	x.timer = time.AfterFunc(30*time.Second, func() {
		s.desktops.Lock()
		defer s.desktops.Unlock()
		delete(s.desktops.sessions, x.ID)
	})
}
func (s *Server) closeDesktops(mac string) {
	s.desktops.Lock()
	defer s.desktops.Unlock()
	for _, x := range s.desktops.sessions {
		if mac == "" || x.mac == mac {
			s.finishDesktopLocked(x, "closed", "")
		}
	}
}

func (s *Server) expireLocked(x *desktopSession, ttl time.Duration, reason string) {
	if x.timer != nil {
		x.timer.Stop()
	}
	x.Deadline = time.Now().Add(ttl)
	deadline := x.Deadline
	x.timer = time.AfterFunc(ttl, func() {
		s.desktops.Lock()
		defer s.desktops.Unlock()
		if x.Deadline == deadline {
			if reason == "wake_timeout" {
				if e := s.reg.Get(x.mac); e != nil && e.Snapshot().State == "online" {
					reason = "rdp_unreachable"
				}
			}
			s.finishDesktopLocked(x, "failed", reason)
		}
	})
}

func (s *Server) createDesktop(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	if !desktopInput(w, r, &body) {
		return
	}
	user, _, _ := r.BasicAuth()
	mac := config.NormalizeMAC(r.PathValue("mac"))
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	if !s.desktopAllowed(mac, user) {
		writeErr(w, 403, codeBadParam, "此主机未授权桌面访问")
		return
	}
	s.desktops.Lock()
	defer s.desktops.Unlock()
	busy := false
	pending := 0
	for _, x := range s.desktops.sessions {
		if x.mac == mac && x.user == user && body.Key != "" && x.key == body.Key {
			writeJSON(w, 200, x)
			return
		}
		if x.mac == mac && (x.State == "connecting" || x.State == "active") {
			busy = true
		}
		if x.State != "failed" && x.State != "closed" {
			pending++
		}
	}
	if busy {
		writeErr(w, 409, codeBadParam, "此主机已有连接")
		return
	}
	if pending >= 16 || len(s.desktops.sessions) >= 128 {
		writeErr(w, 429, codeBadParam, "桌面会话已满")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	x := &desktopSession{
		ID: rand.Text(), State: "preparing", ctx: ctx, cancel: cancel,
		user: user, mac: mac, key: body.Key,
		identity: s.reg.Get(mac).IdentityKey(),
	}
	s.desktops.sessions[x.ID] = x
	s.expireLocked(x, time.Duration(s.cfg.WakeTimeoutS)*time.Second, "wake_timeout")
	go s.prepareDesktop(x)
	writeJSON(w, 201, x)
}

func (s *Server) desktopTarget(mac string) registry.DesktopEndpoint {
	if h, ok := s.cfg.Desktop.Hosts[mac]; ok {
		return registry.DesktopEndpoint{Address: h.Address, Fingerprint: h.Fingerprint}
	}
	if e := s.reg.Get(mac); e != nil {
		return e.DesktopEndpoint()
	}
	return registry.DesktopEndpoint{}
}

// Registration holds identityMu. Pending wake requests pick up the new address
// on their next probe. Claimed sessions must not survive an endpoint change.
func (s *Server) desktopEndpointChanged(mac string) {
	if _, fixed := s.cfg.Desktop.Hosts[mac]; fixed {
		return
	}
	s.desktops.Lock()
	defer s.desktops.Unlock()
	for _, x := range s.desktops.sessions {
		if x.mac == mac && (x.State == "ready" || x.State == "connecting" || x.State == "active") {
			s.finishDesktopLocked(x, "failed", "identity_changed")
		}
	}
}

func (s *Server) prepareDesktop(x *desktopSession) {
	delay := time.Second
	for {
		target := s.desktopTarget(x.mac)
		reachable := false
		if target.Address != "" && target.Fingerprint != "" {
			conn, err := s.dialDesktop(x.ctx, "tcp", net.JoinHostPort(target.Address, "3389"))
			if conn != nil {
				conn.Close()
			}
			reachable = err == nil
		}
		if !s.desktopProbeResult(x, target, reachable) {
			return
		}
		select {
		case <-x.ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(5*time.Second, delay*2)
	}
}

// Return true while a wake is pending. The identity lock keeps deletion from
// racing the shared WOL operation and re-creating a just-removed registry entry.
func (s *Server) desktopProbeResult(x *desktopSession, target registry.DesktopEndpoint, reachable bool) bool {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	s.desktops.Lock()
	defer s.desktops.Unlock()
	if x.ctx.Err() != nil {
		return false
	}
	e := s.reg.Get(x.mac)
	if e.IdentityKey() != x.identity {
		s.finishDesktopLocked(x, "failed", "identity_changed")
		return false
	}
	if target != s.desktopTarget(x.mac) {
		return true
	}
	if reachable {
		x.target = target
		x.State = "ready"
		s.expireLocked(x, 3*time.Minute, "expired")
		return false
	}
	if e.Snapshot().State == "online" && (target.Fingerprint == "" || target.Address == "") {
		s.finishDesktopLocked(x, "failed", "rdp_not_reported")
		return false
	}
	if x.State == "waking" {
		return true
	}
	switch e.Snapshot().State {
	case "offline":
		packet, err := wol.BuildMagicPacket(x.mac)
		if err == nil {
			err = s.sendWake(x.mac, packet)
		}
		if err != nil {
			s.finishDesktopLocked(x, "failed", "wake_failed")
			return false
		}
	case "pending_online":
		// Another request already sent the magic packet.
	default:
		s.finishDesktopLocked(x, "failed", "rdp_unreachable")
		return false
	}
	x.State = "waking"
	return true
}

func (s *Server) ownedDesktop(w http.ResponseWriter, r *http.Request) *desktopSession {
	user, _, _ := r.BasicAuth()
	x := s.desktops.sessions[r.PathValue("id")]
	if x == nil || x.user != user || !s.desktopAllowed(x.mac, user) || s.reg.Get(x.mac).IdentityKey() != x.identity {
		writeErr(w, 404, codeBadParam, "桌面会话不存在")
		return nil
	}
	return x
}

func (s *Server) sessionDesktop(w http.ResponseWriter, r *http.Request) {
	s.desktops.Lock()
	defer s.desktops.Unlock()
	x := s.ownedDesktop(w, r)
	if x == nil {
		return
	}
	if r.Method == "DELETE" {
		if !sameDesktopOrigin(r) {
			writeErr(w, 403, codeBadParam, "需要同源请求")
			return
		}
		s.finishDesktopLocked(x, "closed", "")
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, x)
}

func (s *Server) connectDesktop(w http.ResponseWriter, r *http.Request) {
	var body struct{ Username, Password, Domain, Resolution string }
	if !desktopInput(w, r, &body) {
		return
	}
	if body.Password == "" || body.Username == "" || (body.Resolution != "1080p" && body.Resolution != "720p") {
		writeErr(w, 400, codeBadParam, "需要工作账号、密码和显示档位")
		return
	}
	s.desktops.Lock()
	defer s.desktops.Unlock()
	x := s.ownedDesktop(w, r)
	if x == nil {
		return
	}
	if x.State != "ready" || time.Now().After(x.Deadline) {
		writeErr(w, 409, codeBadParam, "会话未就绪")
		return
	}
	active := 0
	for _, other := range s.desktops.sessions {
		if other.State == "active" || other.State == "connecting" {
			active++
			if other.mac == x.mac {
				writeErr(w, 409, codeBadParam, "此主机已有连接")
				return
			}
		}
	}
	if active >= 4 {
		writeErr(w, 429, codeBadParam, "桌面连接已满")
		return
	}
	x.width, x.height = 1920, 1080
	if body.Resolution == "720p" {
		x.width, x.height = 1280, 720
	}
	x.credentials = desktop.Credentials{Username: body.Username, Password: body.Password, Domain: body.Domain}
	x.State = "connecting"
	x.token = rand.Text()
	s.expireLocked(x, 30*time.Second, "expired")
	http.SetCookie(w, &http.Cookie{Name: "wrs_desktop", Value: x.token, Path: "/api/v1/desktop/sessions/" + x.ID + "/tunnel", MaxAge: 30, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, 200, x)
}

func (s *Server) tunnelDesktop(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("wrs_desktop")
	if err != nil || !sameDesktopOrigin(r) || !websocket.IsWebSocketUpgrade(r) || !slices.Contains(websocket.Subprotocols(r), "guacamole") {
		writeErr(w, 403, codeBadParam, "无效桌面连接")
		return
	}
	s.desktops.Lock()
	x := s.desktops.sessions[r.PathValue("id")]
	if x == nil || x.State != "connecting" || x.token == "" || time.Now().After(x.Deadline) || subtle.ConstantTimeCompare([]byte(x.token), []byte(cookie.Value)) != 1 || !s.desktopAllowed(x.mac, x.user) || s.reg.Get(x.mac).IdentityKey() != x.identity {
		s.desktops.Unlock()
		writeErr(w, 403, codeBadParam, "桌面连接已失效")
		return
	}
	cred := x.credentials
	x.credentials = desktop.Credentials{}
	x.token = ""
	s.expireLocked(x, 45*time.Second, "rdp_connection_failed")
	s.desktops.Unlock()
	upgrade := websocket.Upgrader{Subprotocols: []string{"guacamole"}, HandshakeTimeout: 5 * time.Second}
	ws, err := upgrade.Upgrade(w, r, nil)
	if err == nil {
		err = desktop.Relay(x.ctx, ws, s.dialDesktop, x.ID, x.target.Address, x.target.Fingerprint, &cred, x.width, x.height, func() {
			s.desktops.Lock()
			defer s.desktops.Unlock()
			x.JoinedAt = time.Now()
		}, func() {
			s.desktops.Lock()
			defer s.desktops.Unlock()
			if x.State == "connecting" {
				x.timer.Stop()
				x.Deadline = time.Time{}
				x.State = "active"
				x.FirstFrameAt = time.Now()
			}
		})
	}
	s.desktops.Lock()
	defer s.desktops.Unlock()
	reason := "gateway_unavailable"
	if err != nil {
		switch err.Error() {
		case "rdp_unreachable", "rdp_auth_failed", "rdp_identity_mismatch", "rdp_connection_failed":
			reason = err.Error()
		}
	}
	if x.State == "active" && (errors.Is(err, io.EOF) || x.ctx.Err() != nil) {
		s.finishDesktopLocked(x, "closed", "")
	} else {
		s.finishDesktopLocked(x, "failed", reason)
	}
}
