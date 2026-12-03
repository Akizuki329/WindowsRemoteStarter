package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"wrs-nas/internal/enrollment"
)

// TestEnrollFlow 完整审批流：申请(pending) → 前端批准 → 长连接收到证书 → 幂等重取。
func TestEnrollFlow(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()

	csrPEM, _ := env.ca.GenCSR(t, testMAC, "127.0.0.1")
	enrollBody := map[string]any{
		"protocol": 1, "mac": testMAC, "hostname": "PC1",
		"csr_pem": string(csrPEM), "ips": []string{"127.0.0.1"},
	}

	// 1. 主机发起申请（无证书），挂起等待审批
	type enrollResp struct {
		code int
		raw  []byte
	}
	resCh := make(chan enrollResp, 1)
	go func() {
		resp, raw := doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/enroll", "", "", enrollBody)
		resCh <- enrollResp{resp.StatusCode, raw}
	}()

	// 2. 等待申请出现在审批列表
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, raw := doReq(t, env.noCert, http.MethodGet, env.front.URL+"/api/v1/hosts/enrollments", "admin", "admin-pass", nil)
		var list struct {
			Enrollments []enrollment.View `json:"enrollments"`
		}
		_ = json.Unmarshal(raw, &list)
		if len(list.Enrollments) == 1 && list.Enrollments[0].State == "pending" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("申请未出现在审批列表")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 3. 前端批准
	resp, raw := doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/enrollments/"+testMAC+"/approve", "admin", "admin-pass", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("批准 = %d: %s", resp.StatusCode, raw)
	}

	// 4. 挂起的申请长连接应收到证书
	select {
	case r := <-resCh:
		if r.code != http.StatusOK {
			t.Fatalf("申请应答 = %d: %s", r.code, r.raw)
		}
		var out struct {
			OK      bool   `json:"ok"`
			State   string `json:"state"`
			CertPEM string `json:"cert_pem"`
			CAPEM   string `json:"ca_pem"`
		}
		if err := json.Unmarshal(r.raw, &out); err != nil {
			t.Fatal(err)
		}
		if !out.OK || out.State != "approved" || out.CertPEM == "" || out.CAPEM == "" {
			t.Fatalf("应答不符: %s", r.raw)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("申请长连接未在批准后收到证书")
	}

	// 5. 被批准主机再次申请（幂等）应立即拿到证书
	resp, raw = doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/enroll", "", "", enrollBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("幂等申请 = %d: %s", resp.StatusCode, raw)
	}
}

func TestEnrollReject(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()

	csrPEM, _ := env.ca.GenCSR(t, testMAC)
	body := map[string]any{"mac": testMAC, "csr_pem": string(csrPEM)}
	resCh := make(chan int, 1)
	go func() {
		resp, _ := doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/enroll", "", "", body)
		resCh <- resp.StatusCode
	}()
	time.Sleep(200 * time.Millisecond)
	resp, _ := doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/enrollments/"+testMAC+"/reject", "admin", "admin-pass", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("拒绝 = %d", resp.StatusCode)
	}
	select {
	case code := <-resCh:
		if code != http.StatusForbidden {
			t.Fatalf("被拒申请应答 = %d，期望 403", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("被拒申请未收到应答")
	}
}

func TestPasswordQueuedWhenOffline(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	// 主机已注册但监听端口未开 → 反向下发失败 → 转暂存
	regBody := map[string]any{"mac": testMAC,
		"network": map[string]any{"ips": []string{"127.0.0.1"}, "listen_port": 15888}}
	resp, _ := doReq(t, env.hostCli, http.MethodPost, env.host.URL+"/api/v1/hosts/register", "", "", regBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("注册 = %d", resp.StatusCode)
	}
	resp, raw := doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/"+testMAC+"/password", "admin", "admin-pass",
		map[string]any{"username": "wrs-auto", "password": "secret"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("下发 = %d: %s", resp.StatusCode, raw)
	}
	var out struct {
		Delivery string `json:"delivery"`
		CmdID    string `json:"cmd_id"`
	}
	_ = json.Unmarshal(raw, &out)
	if out.Delivery != "queued" {
		t.Fatalf("delivery = %q，期望 queued", out.Delivery)
	}
}

func TestPasswordRequiresUsername(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	resp, _ := doReq(t, env.noCert, http.MethodPost, env.front.URL+"/api/v1/hosts/"+testMAC+"/password", "admin", "admin-pass",
		map[string]any{"password": "secret"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("无用户名应 400，得到 %d", resp.StatusCode)
	}
}
