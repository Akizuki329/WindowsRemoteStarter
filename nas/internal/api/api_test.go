package api

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"wrs-nas/internal/ca"
	"wrs-nas/internal/config"
	"wrs-nas/internal/pusher"
	"wrs-nas/internal/registry"
	"wrs-nas/internal/testutil"
	"wrs-nas/internal/version"
)

const testMAC = "aa:bb:cc:dd:ee:ff"

type testEnv struct {
	server    *Server
	stateFile string
	front     *httptest.Server // 管理端口（前端/enroll/管理接口）
	host      *httptest.Server // 主机端口（register/heartbeat，mTLS 强制）
	ca        *testutil.MiniCA
	noCert    *http.Client // 无客户端证书（前端/申请场景）
	hostCli   *http.Client // 带主机客户端证书（身份 = testMAC）
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	mini := testutil.NewMiniCA(t)
	caMgr, err := ca.LoadBytes(mini.CertPEM, mini.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("admin-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Auth.Users = map[string]string{"admin": string(hash)}

	cfg.HeartbeatIntervalS = 60
	cfg.HostTTLS = 120
	cfg.WakeTimeoutS = 300
	cfg.HostCertValidityS = 3600
	cfg.Server.TLSCert = "unused" // New 会加载自签证书；测试用临时文件
	cfg.Server.TLSKey = "unused"

	// 临时 WRS 自签证书（供 api.New 加载）
	tmpDir := t.TempDir()
	cfg.StateFile = filepath.Join(tmpDir, "hosts.json")
	selfCertPEM, selfKeyPEM := mini.SignServer(t, "wrs-self")
	selfCertPath := filepath.Join(tmpDir, "self.crt")
	selfKeyPath := filepath.Join(tmpDir, "self.key")
	if err := os.WriteFile(selfCertPath, selfCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(selfKeyPath, selfKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Server.TLSCert = selfCertPath
	cfg.Server.TLSKey = selfKeyPath

	nasCertPEM, nasKeyPEM := mini.SignHost(t, "nas-server", "127.0.0.1")
	nasCert, err := tls.X509KeyPair(nasCertPEM, nasKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	reg := registry.New()

	pushCli := pusher.New(caMgr.Pool(), nasCert)
	s, err := New(cfg, reg, caMgr, pushCli, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 两个测试服务器共用同一个服务器证书（客户端信任一次即可）
	serverCertPEM, serverKeyPEM := mini.SignServer(t, "wrs-nas")
	serverCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewUnstartedServer(s.FrontHandler())
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.NoClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	ts.StartTLS()

	hts := httptest.NewUnstartedServer(s.HostHandler())
	hts.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caMgr.Pool(),
		MinVersion:   tls.VersionTLS12,
	}
	hts.StartTLS()

	noCert := ts.Client()

	hostCertPEM, hostKeyPEM := mini.SignHost(t, testMAC, "127.0.0.1")
	hostCert, err := tls.X509KeyPair(hostCertPEM, hostKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	tr := ts.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{hostCert}
	hostCli := &http.Client{Transport: tr}

	leaf, err := x509.ParseCertificate(hostCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	reg.Bind(testMAC, keyID(leaf.RawSubjectPublicKeyInfo))
	return &testEnv{server: s, stateFile: cfg.StateFile, front: ts, host: hts, ca: mini, noCert: noCert, hostCli: hostCli}
}

// doReq 发起请求，返回响应与原始 body。
func doReq(t *testing.T, client *http.Client, method, path, user, pass string, body any) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if user != "" {
		req.Header.Set("Authorization", "Basic "+
			base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, raw
}

func TestHealthzNoAuth(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	resp, _ := doReq(t, env.noCert, http.MethodGet, env.front.URL+"/healthz", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz = %d", resp.StatusCode)
	}
}

func TestVersionNoAuth(t *testing.T) {
	oldRelease, oldCommit := version.Release, version.Commit
	version.Release, version.Commit = "V1.3", "20f3c58"
	defer func() { version.Release, version.Commit = oldRelease, oldCommit }()

	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	resp, raw := doReq(t, env.noCert, http.MethodGet, env.front.URL+"/api/v1/version", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("version = %d", resp.StatusCode)
	}
	var got struct {
		OK      bool   `json:"ok"`
		Version string `json:"version"`
		Release string `json:"release"`
		Commit  string `json:"commit"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.OK || got.Version != "V1.3-20f3c58" || got.Release != "V1.3" || got.Commit != "20f3c58" {
		t.Fatalf("version body = %s", raw)
	}
}

func TestListHostsUnauthorized(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	resp, _ := doReq(t, env.noCert, http.MethodGet, env.front.URL+"/api/v1/hosts", "", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证应 401，得到 %d", resp.StatusCode)
	}
}

func TestRegisterWithoutCertRejected(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	// 主机端口在 TLS 层强制 mTLS：无证书客户端握手即被拒绝（比 403 更严格）
	req, err := http.NewRequest(http.MethodPost,
		env.host.URL+"/api/v1/hosts/register", bytes.NewReader([]byte(`{"mac":"aa:bb:cc:dd:ee:ff"}`)))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := env.noCert.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("无证书注册应在 TLS 握手阶段被拒绝，却得到 HTTP %d", resp.StatusCode)
	}
}

func TestRegisterWithCertOK(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	resp, _ := doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/register", "", "",
		map[string]any{
			"mac":     testMAC,
			"host":    map[string]any{"hostname": "PC1", "os": "Windows 11", "arch": "x64"},
			"network": map[string]any{"ips": []string{"127.0.0.1"}, "listen_port": 15888},
		})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("注册 = %d", resp.StatusCode)
	}

	resp, raw := doReq(t, env.noCert, http.MethodGet, env.front.URL+"/api/v1/hosts", "admin", "admin-pass", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("列表 = %d", resp.StatusCode)
	}
	var list struct {
		Hosts []registry.HostView `json:"hosts"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Hosts) != 1 || list.Hosts[0].State != "online" || list.Hosts[0].MAC != testMAC {
		t.Fatalf("主机列表不符: %+v", list.Hosts)
	}
}

func TestRegisterMACMustMatchCert(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	resp, _ := doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/register", "", "",
		map[string]any{"mac": "11:22:33:44:55:66"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("MAC 与证书不一致应 403，得到 %d", resp.StatusCode)
	}
}

func TestDeleteHost(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	// 注册一台主机
	regBody := map[string]any{"mac": testMAC,
		"network": map[string]any{"ips": []string{"127.0.0.1"}, "listen_port": 15888}}
	resp, _ := doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/register", "", "", regBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("注册 = %d", resp.StatusCode)
	}
	// 删除
	resp, _ = doReq(t, env.noCert, http.MethodDelete, env.front.URL+"/api/v1/hosts/"+testMAC, "admin", "admin-pass", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("删除 = %d", resp.StatusCode)
	}
	// 列表应为空
	resp, raw := doReq(t, env.noCert, http.MethodGet, env.front.URL+"/api/v1/hosts", "admin", "admin-pass", nil)
	var list struct {
		Hosts []registry.HostView `json:"hosts"`
	}
	_ = json.Unmarshal(raw, &list)
	if len(list.Hosts) != 0 {
		t.Fatalf("删除后列表应空: %+v", list.Hosts)
	}
	resp, _ = doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/register", "", "", regBody)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("deleted certificate registration = %d", resp.StatusCode)
	}
	// 重复删除 → 404
	resp, _ = doReq(t, env.noCert, http.MethodDelete, env.front.URL+"/api/v1/hosts/"+testMAC, "admin", "admin-pass", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("重复删除应 404，得到 %d", resp.StatusCode)
	}
}

func TestDeleteHostRequiresAuth(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	resp, _ := doReq(t, env.noCert, http.MethodDelete, env.front.URL+"/api/v1/hosts/"+testMAC, "", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无认证删除应 401，得到 %d", resp.StatusCode)
	}
}

func TestStopUnknownHost(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	resp, _ := doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/"+"02:00:00:00:00:01"+"/stop", "admin", "admin-pass",
		map[string]any{})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("未报备主机急停应 404，得到 %d", resp.StatusCode)
	}
}

func TestShutdownUnknownHost(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	resp, _ := doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/"+"02:00:00:00:00:01"+"/shutdown", "admin", "admin-pass",
		map[string]any{})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("未报备主机关机应 404，得到 %d", resp.StatusCode)
	}
}

func TestShutdownUnreachableHost(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	// 报备 IP 127.0.0.1:15888 但无监听 → 下发失败 502
	regBody := map[string]any{"mac": testMAC,
		"network": map[string]any{"ips": []string{"127.0.0.1"}, "listen_port": 15888}}
	resp, _ := doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/register", "", "", regBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("注册 = %d", resp.StatusCode)
	}
	resp, _ = doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/"+testMAC+"/shutdown", "admin", "admin-pass",
		map[string]any{})
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("主机不可达关机应 502，得到 %d", resp.StatusCode)
	}
}

func TestRefreshProbeMarksOffline(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	regBody := map[string]any{"mac": testMAC,
		"network": map[string]any{"ips": []string{"127.0.0.1"}, "listen_port": 15888}}
	resp, _ := doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/register", "", "", regBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("注册 = %d", resp.StatusCode)
	}
	// ping 不通（无监听）→ 探测后置离线
	resp, raw := doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/"+testMAC+"/refresh", "admin", "admin-pass",
		map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("探测 = %d", resp.StatusCode)
	}
	var out struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal(raw, &out)
	if out.State != "offline" {
		t.Fatalf("探测失败应置 offline，得到 %q", out.State)
	}
}

func TestHeartbeatFlow(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	regBody := map[string]any{"mac": testMAC,
		"network": map[string]any{"ips": []string{"127.0.0.1"}, "listen_port": 15888}}
	resp, _ := doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/register", "", "", regBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("注册 = %d", resp.StatusCode)
	}
	resp, _ = doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/"+testMAC+"/heartbeat", "", "",
		map[string]any{"protocol": 1})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("心跳 = %d", resp.StatusCode)
	}
}

func TestWindowsProbeHooksAndUpdate(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	cert := env.hostCli.Transport.(*http.Transport).TLSClientConfig.Certificates[0]

	states := make(chan string, 2)
	var deliveries atomic.Int32
	host := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/shutdown":
			var msg pusher.ShutdownMessage
			if json.NewDecoder(r.Body).Decode(&msg) != nil || msg.CmdID == "" || msg.Reboot {
				http.Error(w, "invalid shutdown", 400)
				return
			}
			_ = json.NewEncoder(w).Encode(pusher.AckMessage{CmdID: msg.CmdID})
			return
		case "/api/v1/password":
			deliveries.Add(1)
			var msg pusher.PasswordMessage
			if json.NewDecoder(r.Body).Decode(&msg) != nil || msg.Username != "win" || msg.Password != "win-secret" {
				http.Error(w, "invalid", 400)
				return
			}
			_ = json.NewEncoder(w).Encode(pusher.AckMessage{CmdID: msg.CmdID})
			return
		case "/api/v1/update/status":
			_ = json.NewEncoder(w).Encode(map[string]string{"state": "idle", "version": "V1.4-test"})
			return
		case "/api/v1/update/start":
			_ = json.NewEncoder(w).Encode(map[string]string{"state": "running", "version": "V1.4-test"})
			return
		case "/api/v1/hooks":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "hooks": []string{"backup.ps1"}, "hook_status": map[string]any{"backup.ps1": map[string]any{"state": "failed", "exit_code": 17}}})
			return
		case "/api/v1/hooks/run":
			var payload map[string]string
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload["name"] != "backup.ps1" {
				http.Error(w, "unknown hook", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
			return
		}
		select {
		case state := <-states:
			_ = json.NewEncoder(w).Encode(map[string]string{"login_state": state})
		default:
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
	host.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    env.ca.Pool,
		MinVersion:   tls.VersionTLS12,
	}
	host.StartTLS()
	defer host.Close()

	ip, portText, err := net.SplitHostPort(host.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	regBody := map[string]any{"mac": testMAC,
		"network": map[string]any{"ips": []string{ip}, "listen_port": port}}
	resp, raw := doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/register", "", "", regBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register = %d: %s", resp.StatusCode, raw)
	}

	updateURL := env.front.URL + "/api/v1/hosts/" + testMAC + "/update"
	resp, raw = doReq(t, env.noCert, http.MethodGet, updateURL, "admin", "admin-pass", nil)
	var status pusher.HostUpdateStatus
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &status) != nil || status.State != "idle" || status.Version != "V1.4-test" {
		t.Fatalf("query update = %d: %s", resp.StatusCode, raw)
	}
	resp, _ = doReq(t, env.noCert, http.MethodPost, updateURL, "admin", "admin-pass", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unmarked update = %d", resp.StatusCode)
	}
	req, err := http.NewRequest(http.MethodPost, updateURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-WRS-Update", "1")
	req.SetBasicAuth("admin", "admin-pass")
	resp, err = env.noCert.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&status) != nil || status.State != "running" {
		t.Fatalf("start update = %d, %+v", resp.StatusCode, status)
	}

	hooksURL := env.front.URL + "/api/v1/hosts/" + testMAC + "/hooks"
	resp, raw = doReq(t, env.noCert, http.MethodGet, hooksURL, "admin", "admin-pass", nil)
	var listed struct {
		Hooks  []string
		Status map[string]pusher.HookStatus `json:"hook_status"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &listed) != nil ||
		len(listed.Hooks) != 1 || listed.Hooks[0] != "backup.ps1" {
		t.Fatalf("list hooks = %d: %s", resp.StatusCode, raw)
	}
	if status := listed.Status["backup.ps1"]; status.State != "failed" || status.ExitCode == nil || *status.ExitCode != 17 {
		t.Fatalf("unexpected hook status: %s", raw)
	}
	for name, want := range map[string]int{"backup.ps1": http.StatusOK, "missing.ps1": http.StatusBadGateway} {
		resp, raw = doReq(t, env.noCert, http.MethodPost, hooksURL+"/run", "admin", "admin-pass", map[string]string{"name": name})
		if resp.StatusCode != want {
			t.Fatalf("run %s = %d: %s", name, resp.StatusCode, raw)
		}
	}

	for _, state := range []string{"logged_out", "awaiting_provider", "logging_in", "login_failed", "logged_in", "unknown"} {
		if state != "unknown" {
			states <- state
		}
		resp, raw := doReq(t, env.noCert, http.MethodPost,
			env.front.URL+"/api/v1/hosts/"+testMAC+"/refresh", "admin", "admin-pass", nil)
		var result struct {
			State      string `json:"state"`
			LoginState string `json:"login_state"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || result.State != "online" || result.LoginState != state {
			t.Fatalf("refresh with %s = %d: %s", state, resp.StatusCode, raw)
		}
	}

	s := env.server
	url := env.front.URL + "/api/v1/hosts/" + testMAC + "/schedules"
	input := map[string]any{"name": "backup.ps1", "at": "08:30", "days": 2}
	checkOptions := func(state string, wantOnline, wantWaiting bool, wantHooks int) {
		t.Helper()
		if state != "" {
			states <- state
		}
		resp, raw := doReq(t, env.noCert, "GET", url+"?hooks=1", "admin", "admin-pass", nil)
		var options scheduleOptions
		if resp.StatusCode != 200 || json.Unmarshal(raw, &options) != nil || options.Online != wantOnline || options.Waiting != wantWaiting || len(options.Hooks) != wantHooks {
			t.Fatalf("schedule options in %q: %d %s", state, resp.StatusCode, raw)
		}
	}
	checkOptions("logged_out", true, true, 0)
	checkOptions("logged_in", true, false, 1)
	states <- "logged_out"
	resp, raw = doReq(t, env.noCert, "POST", url, "admin", "admin-pass", input)
	if resp.StatusCode != 409 {
		t.Fatalf("accepted hook without session: %s", raw)
	}
	states <- "logged_in"
	resp, raw = doReq(t, env.noCert, "POST", url, "admin", "admin-pass", map[string]any{"name": "missing.ps1", "at": "08:30", "days": 2})
	if resp.StatusCode != 409 {
		t.Fatalf("accepted unlisted hook: %s", raw)
	}
	states <- "logged_in"
	resp, raw = doReq(t, env.noCert, "POST", url, "admin", "admin-pass", input)
	var result struct{ Tasks []task }
	if resp.StatusCode != 200 || json.Unmarshal(raw, &result) != nil || len(result.Tasks) != 1 {
		t.Fatalf("create: %s", raw)
	}
	states <- "logged_in"
	resp, _ = doReq(t, env.noCert, "POST", url, "admin", "admin-pass", input)
	if resp.StatusCode != 409 {
		t.Fatal("duplicate accepted")
	}
	id := result.Tasks[0].ID
	p := s.store
	now := time.Date(2026, 12, 14, 8, 30, 0, 0, beijing)
	update := func(method string, input any, want int) {
		t.Helper()
		resp, raw := doReq(t, env.noCert, method, url+"/"+id, "admin", "admin-pass", input)
		if resp.StatusCode != want {
			t.Fatalf("%s schedule: %d %s", method, resp.StatusCode, raw)
		}
	}
	if err := s.reg.MarkOffline(testMAC); err != nil {
		t.Fatal(err)
	}
	checkOptions("", false, false, 0)
	power := map[string]any{"kind": "wake", "at": "07:00", "days": 2}
	resp, raw = doReq(t, env.noCert, "POST", url, "admin", "admin-pass", power)
	if resp.StatusCode != 409 {
		t.Fatalf("offline create: %s", raw)
	}
	update("PUT", power, 409)
	update("PATCH", map[string]bool{"paused": true}, 409)
	update("DELETE", nil, 409)
	if len(p.Tasks) != 1 || p.Tasks[id].Paused || p.Tasks[id].Name != "backup.ps1" {
		t.Fatal("offline changes persisted")
	}
	if err := s.reg.Heartbeat(testMAC); err != nil {
		t.Fatal(err)
	}
	states <- "logged_in"
	update("PUT", map[string]any{"name": "missing.ps1", "at": "08:30", "days": 2}, 409)
	update("PATCH", map[string]bool{}, 400)
	update("PATCH", map[string]bool{"paused": true}, 200)
	update("PUT", map[string]any{"kind": "wake", "at": "08:30", "days": 2}, 200)
	if v := p.Tasks[id]; !v.Paused || v.Kind != taskWake || v.Name != "" {
		t.Fatal(v)
	}
	s.tick(t.Context(), now)
	if p.Tasks[id].Last != "" {
		t.Fatal("paused task dispatched")
	}
	resp, raw = doReq(t, env.noCert, "POST", url, "admin", "admin-pass", map[string]any{"kind": "shutdown", "at": "08:30", "days": 2})
	if resp.StatusCode != 200 {
		t.Fatalf("paused task blocked new schedule: %s", raw)
	}
	update("PATCH", map[string]bool{"paused": false}, 409)
	if !p.Tasks[id].Paused {
		t.Fatal("conflicting task resumed")
	}
	for other := range p.Tasks {
		if other != id {
			resp, _ = doReq(t, env.noCert, "DELETE", url+"/"+other, "admin", "admin-pass", nil)
			if resp.StatusCode != 200 {
				t.Fatal("remove conflict")
			}
		}
	}
	states <- "logged_in"
	update("PUT", input, 200)
	states <- "logged_out"
	update("PATCH", map[string]bool{"paused": false}, 409)
	states <- "logged_in"
	update("PATCH", map[string]bool{"paused": false}, 200)
	s.tick(t.Context(), now.AddDate(0, 0, -1))
	if p.Tasks[id].Last != "" {
		t.Fatal("wrong weekday")
	}
	states <- "logged_in"
	s.tick(t.Context(), now)
	for end := time.Now().Add(3 * time.Second); ; {
		p.Lock()
		busy := p.busy[testMAC]
		p.Unlock()
		if !busy {
			break
		}
		if time.Now().After(end) {
			t.Fatal("schedule stalled")
		}
		time.Sleep(time.Millisecond)
	}
	if p.Tasks[id].Result != "已启动" {
		t.Fatal(p.Tasks[id])
	}
	states <- "logged_in"
	update("PUT", input, 200)
	if p.Tasks[id].Result != "已启动" || p.Tasks[id].Last == "" {
		t.Fatal("lost run history")
	}
	s.tick(t.Context(), now.Add(30*time.Second))
	p.Lock()
	busy := p.busy[testMAC]
	p.Unlock()
	if busy {
		t.Fatal("duplicate dispatch")
	}

	v := p.Tasks[id]
	v.Result = pending
	p.Tasks[id] = v
	update("PATCH", map[string]bool{"paused": true}, 409)
	passwordURL := env.front.URL + "/api/v1/hosts/" + testMAC + "/password"
	save := loginRequest{Username: "win", Password: "win-secret", Save: true}
	reuse := loginRequest{UseSaved: true}
	login := func(req loginRequest, prior, after, want string) {
		t.Helper()
		states <- prior
		resp, raw := doReq(t, env.noCert, "POST", passwordURL, "admin", "admin-pass", req)
		var attempt struct {
			ID string `json:"cmd_id"`
		}
		if resp.StatusCode != 200 || json.Unmarshal(raw, &attempt) != nil || attempt.ID == "" || bytes.Contains(raw, []byte("win-secret")) {
			t.Fatalf("login: %d %s", resp.StatusCode, raw)
		}
		p.Lock()
		_, saved := p.Credentials[testMAC]
		p.Unlock()
		if req.Save && saved {
			t.Fatal("ACK promoted to login success")
		}
		states <- after
		for end := time.Now().Add(5 * time.Second); s.shouldTrack(testMAC, attempt.ID); {
			if time.Now().After(end) {
				t.Fatal("login still pending")
			}
			time.Sleep(10 * time.Millisecond)
		}
		s.cmdMu.Lock()
		outcome := s.cmdLog[attempt.ID].Result
		s.cmdMu.Unlock()
		if outcome != want {
			t.Fatalf("login outcome: got %s, want %s", outcome, want)
		}
	}
	login(save, "logged_out", "login_failed", "login_failed")
	login(save, "login_failed", "logged_in", "saved")
	cred := p.Credentials[testMAC]
	if cred.Pass != "win-secret" {
		t.Fatal("credentials not saved")
	}
	before := deliveries.Load()
	for _, req := range []loginRequest{reuse, save, {Username: "win", Password: "win-secret"}} {
		for _, state := range []string{"logged_in", "logging_in", "awaiting_provider", "unknown"} {
			states <- state
			resp, raw := doReq(t, env.noCert, "POST", passwordURL, "admin", "admin-pass", req)
			if resp.StatusCode != 409 || deliveries.Load() != before || p.Credentials[testMAC] != cred {
				t.Fatalf("unsafe login in %s: %d %s", state, resp.StatusCode, raw)
			}
		}
	}
	login(reuse, "logged_out", "logged_in", "logged_in")
	login(reuse, "logged_out", "logged_out", "login_unconfirmed")
	if p.Credentials[testMAC] != cred {
		t.Fatal("unconfirmed login revoked saved credential")
	}
	login(reuse, "logged_out", "login_failed", "invalidated")
	if _, ok := p.Credentials[testMAC]; ok {
		t.Fatal("failed saved credential still active")
	}
	states <- "logged_out"
	resp, raw = doReq(t, env.noCert, "POST", passwordURL, "admin", "admin-pass", reuse)
	if resp.StatusCode != 409 {
		t.Fatalf("reused invalid credential: %s", raw)
	}
	p.Credentials[testMAC] = cred
	loginID, woke := "", false
	states <- "logged_out"
	if got := s.step(t.Context(), testMAC, []task{v}, &loginID, &woke); got != "" || loginID == "" {
		t.Fatalf("send: %s", got)
	}
	states <- "login_failed"
	if got := s.step(t.Context(), testMAC, []task{v}, &loginID, &woke); got != "Windows 登录失败，已清除失效凭据" {
		t.Fatalf("failure: %s", got)
	}
	if _, ok := p.Credentials[testMAC]; ok {
		t.Fatal("schedule retained failed credential")
	}
	s.endAttempt(testMAC, loginID)
	resp, _ = doReq(t, env.noCert, "DELETE", url+"/"+id, "admin", "admin-pass", nil)
	if resp.StatusCode != 200 || len(p.Tasks) != 0 {
		t.Fatal("delete")
	}
	t.Run("scheduled power", func(t *testing.T) {
		create := func(kind, at string, want int) {
			t.Helper()
			resp, raw := doReq(t, env.noCert, "POST", url, "admin", "admin-pass", map[string]any{"kind": kind, "at": at, "days": 2})
			if resp.StatusCode != want {
				t.Fatalf("%s: %d %s", kind, resp.StatusCode, raw)
			}
		}
		create("invalid", "08:00", 400)
		create("wake", "08:00", 200)
		create("wake", "08:00", 409)
		create("shutdown", "08:00", 409)
		create("shutdown", "20:00", 200)
		create("wake", "20:00", 409)
		var wake, shutdown task
		for id, v := range p.Tasks {
			v.Result = pending
			p.Tasks[id] = v
			switch v.Kind {
			case taskWake:
				wake = v
			case taskShutdown:
				shutdown = v
			}
		}
		if wake.ID == "" || shutdown.ID == "" {
			t.Fatal("missing power tasks")
		}
		packets := 0
		s.sendMagic = func(packet []byte) error { packets++; return nil }
		loginID, woke := "", false
		step := func(v task, want string) {
			t.Helper()
			got := s.step(t.Context(), testMAC, []task{v}, &loginID, &woke)
			if got != want || loginID != "" {
				t.Fatalf("%s: %q, attempted login=%v", v.Kind, got, loginID)
			}
		}
		states <- "logged_out"
		step(wake, "主机已在线")
		step(shutdown, "关机命令已送达")
		if err := s.reg.MarkOffline(testMAC); err != nil {
			t.Fatal(err)
		}
		step(shutdown, "主机离线或不可达，未发送关机命令")
		if packets != 0 {
			t.Fatal("unexpected wake")
		}
		step(wake, "")
		step(wake, "")
		if packets != 1 {
			t.Fatal("expected one magic packet")
		}
		resp, raw := doReq(t, env.hostCli, "POST", env.host.URL+"/api/v1/hosts/register", "", "", regBody)
		if resp.StatusCode != 200 {
			t.Fatal(string(raw))
		}
		states <- "logged_out"
		step(wake, "已唤醒并确认在线")
	})
}
