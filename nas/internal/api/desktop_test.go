package api

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"wrs-nas/internal/passwordq"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/bcrypt"
	"wrs-nas/internal/config"
	"wrs-nas/internal/desktop"
	"wrs-nas/internal/registry"
)

// Exercise the same authenticated routes, logger, WebSocket upgrade and socket
// pumps used in production, with loopback fixtures in place of Windows/guacd.
func TestDesktopBrowserFlow(t *testing.T) {
	s := &Server{cfg: &config.Config{}, reg: registry.New(), desktops: desktopSessions{sessions: make(map[string]*desktopSession)}}
	s.cfg.WakeTimeoutS = 10
	hash, _ := bcrypt.GenerateFromPassword([]byte("pass"), bcrypt.MinCost)
	s.cfg.Auth.Users = map[string]string{"admin": string(hash), "other": string(hash)}
	s.reg.Bind(testMAC, "identity")
	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer certServer.Close()
	cert := certServer.TLS.Certificates[0]
	pin := fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))
	s.reg.Register(testMAC, registry.RegisterRequest{Desktop: registry.DesktopEndpoint{Address: "192.168.1.20", Fingerprint: pin}})
	gatewayOpened := make(chan struct{}, 4)
	s.dialDesktop = func(ctx context.Context, network, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		switch addr {
		case "192.168.1.20:3389":
			go func() {
				defer server.Close()
				server.SetDeadline(time.Now().Add(5 * time.Second))
				var request [19]byte
				if _, err := io.ReadFull(server, request[:]); err != nil {
					return
				} // TCP readiness probe
				server.Write([]byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0})
				tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
			}()
		case "127.0.0.1:4822":
			gatewayOpened <- struct{}{}
			go func() {
				defer server.Close()
				server.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(server)
				selectMsg, err := r.ReadString(';')
				if err != nil || selectMsg != "6.select,3.rdp;" {
					return
				}
				io.WriteString(server, "4.args,8.hostname,4.port,8.security,17.cert-fingerprints,8.username,8.password;")
				for i := 0; i < 5; i++ {
					if _, err := r.ReadString(';'); err != nil {
						return
					}
				}
				io.WriteString(server, "5.ready,2.id;4.sync,1.9;")
				io.Copy(io.Discard, r)
			}()
		default:
			client.Close()
			server.Close()
			return nil, fmt.Errorf("unexpected dial")
		}
		return client, nil
	}
	ts := httptest.NewTLSServer(s.FrontHandler())
	defer ts.Close()
	defer s.closeDesktops("")
	api := func(method, path, user, origin, body string, want int) (desktopSession, []*http.Cookie) {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.SetBasicAuth(user, "pass")
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			b, _ := io.ReadAll(res.Body)
			t.Fatalf("%s %s: %d %s", method, path, res.StatusCode, b)
		}
		var info desktopSession
		if err := json.NewDecoder(res.Body).Decode(&info); err != nil {
			t.Fatal(err)
		}
		return info, res.Cookies()
	}
	const create = "/api/v1/hosts/" + testMAC + "/desktop/sessions"
	other, _ := api("POST", create, "other", ts.URL, "{}", 201)
	api("DELETE", "/api/v1/desktop/sessions/"+other.ID, "other", ts.URL, "", 200)
	api("POST", create, "admin", "https://example.invalid", "{}", 403)
	info, _ := api("POST", create, "admin", ts.URL, `{"key":"request-1"}`, 201)
	duplicate, _ := api("POST", create, "admin", ts.URL, `{"key":"request-1"}`, 200)
	if duplicate.ID != info.ID {
		t.Fatal("duplicate request created a session")
	}
	path := "/api/v1/desktop/sessions/" + info.ID
	api("GET", path, "other", ts.URL, "", 404)
	wait := func(path, state string) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
			info, _ := api("GET", path, "admin", ts.URL, "", 200)
			if info.State == state {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("did not reach %s", state)
	}
	wait(path, "ready")
	const creds = `{"username":"work","password":"test","resolution":"720p"}`
	_, cookies := api("POST", path+"/connect", "admin", ts.URL, creds, 200)
	api("POST", create, "admin", ts.URL, "{}", 409)
	dial := websocket.Dialer{Subprotocols: []string{"guacamole"}, TLSClientConfig: ts.Client().Transport.(*http.Transport).TLSClientConfig}
	endpoint := "wss" + strings.TrimPrefix(ts.URL, "https") + path + "/tunnel"
	heads := http.Header{"Origin": {ts.URL}, "Cookie": {cookies[0].Name + "=" + cookies[0].Value}}
	ws, _, err := dial.Dial(endpoint, heads)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := 0; i < 2; i++ {
		_, _, err = ws.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := ws.WriteMessage(websocket.TextMessage, []byte("4.sync,1.9;0.,4.ping,1.2;")); err != nil {
		t.Fatal(err)
	}
	_, ping, err := ws.ReadMessage()
	if err != nil || string(ping) != "0.,4.ping,1.2;" {
		t.Fatal(string(ping), err)
	}
	wait(path, "active")
	if conn, res, err := dial.Dial(endpoint, heads); err == nil || res.StatusCode != 403 {
		if conn != nil {
			conn.Close()
		}
		t.Fatal("ticket replay accepted")
	}
	api("DELETE", path, "admin", ts.URL, "", 200)
	wait(path, "closed")
	select {
	case <-gatewayOpened:
	default:
		t.Fatal("no upstream handshake")
	}
	// A different certificate must be rejected before the gateway gets credentials.
	s.reg.Register(testMAC, registry.RegisterRequest{Desktop: registry.DesktopEndpoint{Address: "192.168.1.20", Fingerprint: strings.Repeat("0", 64)}})
	next, _ := api("POST", create, "admin", ts.URL, "{}", 201)
	path = "/api/v1/desktop/sessions/" + next.ID
	wait(path, "ready")
	_, cookies = api("POST", path+"/connect", "admin", ts.URL, creds, 200)
	heads.Set("Cookie", cookies[0].Name+"="+cookies[0].Value)
	ws2, _, err := dial.Dial("wss"+strings.TrimPrefix(ts.URL, "https")+path+"/tunnel", heads)
	if err != nil {
		t.Fatal(err)
	}
	defer ws2.Close()
	wait(path, "failed")
	failed, _ := api("GET", path, "admin", ts.URL, "", 200)
	if failed.Error != "rdp_identity_mismatch" || len(gatewayOpened) != 0 {
		t.Fatal("pin mismatch handling", failed.Error)
	}
}

func TestDesktopExpiryAndHostRemoval(t *testing.T) {
	s := &Server{desktops: desktopSessions{sessions: make(map[string]*desktopSession)}}
	add := func(id string) *desktopSession {
		ctx, cancel := context.WithCancel(context.Background())
		x := &desktopSession{ID: id, State: "connecting", mac: testMAC, ctx: ctx, cancel: cancel, token: "ticket", credentials: desktop.Credentials{Password: "fixture"}}
		s.desktops.Lock()
		s.desktops.sessions[id] = x
		s.desktops.Unlock()
		return x
	}
	x := add("expiring")
	s.desktops.Lock()
	s.expireLocked(x, 5*time.Millisecond, "expired")
	s.desktops.Unlock()
	select {
	case <-x.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("unclaimed ticket did not expire")
	}
	y := add("revoked")
	s.closeDesktops(testMAC)
	s.desktops.Lock()
	defer s.desktops.Unlock()
	for _, session := range []*desktopSession{x, y} {
		if session.ctx.Err() == nil || session.token != "" || session.credentials.Password != "" {
			t.Fatal("session retained credentials after cancellation")
		}
		session.timer.Stop()
	}
	if x.State != "failed" || x.Error != "expired" || y.State != "closed" {
		t.Fatal("incorrect terminal states")
	}
}

// Report a new DHCP address and listener certificate through the host handler.
// The address in the JSON body is intentionally different from the mTLS peer.
func TestDesktopAuthenticatedRegistration(t *testing.T) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	cert := *fixture.Certificate()
	cert.Subject.CommonName = testMAC
	cfg := &config.Config{StateFile: filepath.Join(t.TempDir(), "hosts.json")}
	s := &Server{cfg: cfg, reg: registry.New(), queue: passwordq.New(time.Minute),
		desktops: desktopSessions{sessions: make(map[string]*desktopSession)}}
	s.reg.Bind(testMAC, keyID(cert.RawSubjectPublicKeyInfo))
	report := func(ip, pin string, status int) {
		req := httptest.NewRequest("POST", "https://nas/api/v1/hosts/register",
			strings.NewReader(fmt.Sprintf(`{"rdp_sha256":%q,"network":{"ips":[%q]}}`, pin, ip)))
		req.TLS.PeerCertificates = []*x509.Certificate{&cert}
		req.RemoteAddr = net.JoinHostPort("192.168.1.240", "23456")
		w := httptest.NewRecorder()
		s.HostHandler().ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("registration: %d %s", w.Code, w.Body.String())
		}
	}
	pin := strings.Repeat("01", 32)
	report("192.168.1.117", pin, 200)
	first := s.desktopTarget(testMAC)
	if first.Address != "192.168.1.117" || first.Fingerprint != strings.TrimSuffix(strings.Repeat("01:", 32), ":") {
		t.Fatal(first)
	}
	ctx, cancel := context.WithCancel(context.Background())
	session := &desktopSession{ID: "session", mac: testMAC, ctx: ctx, cancel: cancel, State: "active"}
	s.desktops.sessions[session.ID] = session
	report("192.168.1.20", "invalid", 400)
	if s.desktopTarget(testMAC) != first || ctx.Err() != nil {
		t.Fatal("invalid report changed binding")
	}
	report("192.168.1.20", strings.Repeat("02", 32), 200)
	if ctx.Err() == nil {
		t.Fatal("stale connection survived change")
	}
	data, err := os.ReadFile(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	var entries []registry.PersistedEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatal(err)
	}
	after := registry.New()
	entries[0].Desktop.Address = "192.168.1.240" // persisted by a NAS version that used the TCP peer
	after.Restore(entries)
	if got := after.Get(testMAC).DesktopEndpoint(); got != s.desktopTarget(testMAC) || got.Address != "192.168.1.20" || got.Fingerprint == first.Fingerprint {
		t.Fatal(got)
	}
	report("192.168.1.20", "", 200)
	if s.desktopTarget(testMAC).Fingerprint != "" {
		t.Fatal("stale pin after service stopped reporting it")
	}
	session.timer.Stop()
}
