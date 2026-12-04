package api

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"wrs-nas/internal/registry"
)

func TestEnrollFlow(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()

	csrPEM, _ := env.ca.GenCSR(t, "12:34:56:78:9a:bc", "127.0.0.1")
	body := map[string]any{"mac": "12:34:56:78:9a:bc", "csr_pem": string(csrPEM)}
	endpoint := env.front.URL + "/api/v1/hosts/enroll"
	resp, raw := doReq(t, env.noCert, http.MethodPost, endpoint, "", "", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enrollment = %d: %s", resp.StatusCode, raw)
	}
	var result struct {
		OK      bool   `json:"ok"`
		State   string `json:"state"`
		CertPEM string `json:"cert_pem"`
		CAPEM   string `json:"ca_pem"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.State != "approved" || result.CertPEM == "" || result.CAPEM == "" {
		t.Fatalf("invalid enrollment response: %s", raw)
	}

	persistedKey := func() string {
		raw, err := os.ReadFile(env.stateFile)
		if err != nil {
			t.Fatal(err)
		}
		var entries []registry.PersistedEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatal(err)
		}
		restored := registry.New()
		restored.Restore(entries)
		return restored.Get("12:34:56:78:9a:bc").IdentityKey()
	}
	firstKey := persistedKey()
	if firstKey == "" {
		t.Fatal("binding not persisted")
	}
	resp, _ = doReq(t, env.noCert, http.MethodPost, endpoint, "", "", body)
	if resp.StatusCode != 200 || persistedKey() != firstKey {
		t.Fatal("same-key renewal failed")
	}
	next, _ := env.ca.GenCSR(t, "12:34:56:78:9a:bc")
	body["csr_pem"] = string(next)
	resp, _ = doReq(t, env.noCert, http.MethodPost, endpoint, "", "", body)
	if resp.StatusCode != 409 {
		t.Fatalf("key replacement = %d", resp.StatusCode)
	}
	resp, _ = doReq(t, env.noCert, http.MethodDelete, env.front.URL+"/api/v1/hosts/12:34:56:78:9a:bc", "admin", "admin-pass", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("delete = %d", resp.StatusCode)
	}
	if persistedKey() != "" {
		t.Fatal("deleted key restored")
	}
	resp, _ = doReq(t, env.noCert, http.MethodPost, endpoint, "", "", body)
	if resp.StatusCode != 200 {
		t.Fatalf("re-enroll = %d", resp.StatusCode)
	}
	body["csr_pem"] = "invalid"
	resp, raw = doReq(t, env.noCert, http.MethodPost, endpoint, "", "", body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid CSR = %d: %s", resp.StatusCode, raw)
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
