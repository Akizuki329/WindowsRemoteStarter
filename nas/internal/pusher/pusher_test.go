package pusher

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wrs-nas/internal/testutil"
)

// mTLS 模拟主机：HTTPS 服务器（主机证书），要求客户端证书（验证 NAS 身份）。
func newMockHost(t *testing.T, ca *testutil.MiniCA, mac string) (*httptest.Server, *[]PasswordMessage) {
	t.Helper()
	hostCertPEM, hostKeyPEM := ca.SignHost(t, mac, "127.0.0.1")
	hostCert, err := tls.X509KeyPair(hostCertPEM, hostKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	var received []PasswordMessage
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/password", func(w http.ResponseWriter, r *http.Request) {
		// 验证客户端（NAS）证书
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			t.Error("主机未收到客户端证书（mTLS 失效）")
			http.Error(w, "no client cert", http.StatusForbidden)
			return
		}
		var msg PasswordMessage
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		received = append(received, msg)
		ack := AckMessage{CmdID: msg.CmdID, Status: AckOK}
		_ = json.NewEncoder(w).Encode(ack)
	})
	mux.HandleFunc("POST /api/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/stop", func(w http.ResponseWriter, r *http.Request) {
		var msg StopMessage
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(AckMessage{CmdID: msg.CmdID, Status: AckOK})
	})
	mux.HandleFunc("POST /api/v1/shutdown", func(w http.ResponseWriter, r *http.Request) {
		var msg ShutdownMessage
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(AckMessage{CmdID: msg.CmdID, Status: AckOK})
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{hostCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.Pool,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	return srv, &received
}

// nasClient 模拟 NAS 侧客户端（pusher.Client），证书由同一 CA 签发。
func newNASClientCert(t *testing.T, ca *testutil.MiniCA) tls.Certificate {
	t.Helper()
	certPEM, keyPEM := ca.SignHost(t, "nas-client", "127.0.0.1")
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestSendShutdownAndPing(t *testing.T) {
	ca := testutil.NewMiniCA(t)
	srv, _ := newMockHost(t, ca, "aa:bb:cc:dd:ee:ff")
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	cli := New(ca.Pool, newNASClientCert(t, ca))

	// 关机命令
	status, err := cli.SendShutdown(addr, ShutdownMessage{CmdID: "cmd-shutdown", Reboot: false, TS: 123})
	if err != nil {
		t.Fatal(err)
	}
	if status != AckOK {
		t.Fatalf("关机 ACK = %d", status)
	}

	// 主动探测
	if err := cli.Ping(addr); err != nil {
		t.Fatalf("Ping 失败: %v", err)
	}
}

func TestSendStop(t *testing.T) {
	ca := testutil.NewMiniCA(t)
	srv, _ := newMockHost(t, ca, "aa:bb:cc:dd:ee:ff")
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	cli := New(ca.Pool, newNASClientCert(t, ca))
	status, err := cli.SendStop(addr, StopMessage{CmdID: "cmd-stop", TS: 123})
	if err != nil {
		t.Fatal(err)
	}
	if status != AckOK {
		t.Fatalf("急停 ACK = %d", status)
	}
}

func TestPingUnreachable(t *testing.T) {
	ca := testutil.NewMiniCA(t)
	cli := New(ca.Pool, newNASClientCert(t, ca))
	if err := cli.Ping("127.0.0.1:1"); err == nil {
		t.Fatal("不可达主机 Ping 应失败")
	}
}

func TestSendPasswordMTLS(t *testing.T) {
	ca := testutil.NewMiniCA(t)
	srv, received := newMockHost(t, ca, "aa:bb:cc:dd:ee:ff")
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	cli := New(ca.Pool, newNASClientCert(t, ca))
	status, err := cli.SendPassword(addr, PasswordMessage{
		CmdID:    "cmd-1",
		Username: "wrs-auto",
		Password: "secret",
		TS:       123,
	})
	if err != nil {
		t.Fatal(err)
	}
	if status != AckOK {
		t.Fatalf("status = %d", status)
	}
	if len(*received) != 1 || (*received)[0].CmdID != "cmd-1" || (*received)[0].Password != "secret" {
		t.Fatalf("主机收到的消息不符: %+v", *received)
	}
}

func TestSendPasswordRejectsUntrustedHostCert(t *testing.T) {
	ca := testutil.NewMiniCA(t)
	otherCA := testutil.NewMiniCA(t) // 主机证书由另一个 CA 签发（不可信）
	hostCertPEM, hostKeyPEM := otherCA.SignHost(t, "aa:bb:cc:dd:ee:ff", "127.0.0.1")
	hostCert, err := tls.X509KeyPair(hostCertPEM, hostKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("不应收到请求")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{hostCert}}
	srv.StartTLS()
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	cli := New(ca.Pool, newNASClientCert(t, ca))
	if _, err := cli.SendPassword(addr, PasswordMessage{CmdID: "c"}); err == nil {
		t.Fatal("不可信主机证书应连接失败")
	}
}

func TestSendPasswordRequiresClientCertOnHost(t *testing.T) {
	ca := testutil.NewMiniCA(t)
	// 主机要求客户端证书，但 NAS 客户端不带证书 → 握手失败
	hostCertPEM, hostKeyPEM := ca.SignHost(t, "aa:bb:cc:dd:ee:ff", "127.0.0.1")
	hostCert, _ := tls.X509KeyPair(hostCertPEM, hostKeyPEM)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("不应收到请求")
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{hostCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.Pool,
	}
	srv.StartTLS()
	defer srv.Close()

	// 无证书客户端
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	cli := New(pool, tls.Certificate{})
	addr := strings.TrimPrefix(srv.URL, "https://")
	if _, err := cli.SendPassword(addr, PasswordMessage{CmdID: "c"}); err == nil {
		t.Fatal("NAS 未带证书应被主机拒绝")
	}
}

func TestReverseProbeRequiresBoundKey(t *testing.T) {
	ca := testutil.NewMiniCA(t)
	const mac = "aa:bb:cc:dd:ee:ff"
	srv, _ := newMockHost(t, ca, mac)
	defer srv.Close()
	cert, err := x509.ParseCertificate(srv.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	cli := New(ca.Pool, newNASClientCert(t, ca))
	addr := strings.TrimPrefix(srv.URL, "https://")
	if err := cli.ForHost(mac, hex.EncodeToString(sum[:])).Ping(addr); err != nil {
		t.Fatal(err)
	}
	if err := cli.ForHost(mac, strings.Repeat("0", 64)).Ping(addr); err == nil {
		t.Fatal("accepted unbound key")
	}
}
