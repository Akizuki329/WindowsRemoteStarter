package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"wrs-nas/internal/config"
)

func TestNASUpdateRoutes(t *testing.T) {
	dir := t.TempDir()
	hash, err := bcrypt.GenerateFromPassword([]byte("test-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Auth.Users = map[string]string{"admin": string(hash)}
	s := &Server{cfg: cfg}
	mux := http.NewServeMux()
	s.updateRoutes(mux, dir)

	request := func(method string, authenticated, updateHeader bool, wantCode int, wantState string) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/nas/update", nil)
		if authenticated {
			req.SetBasicAuth("admin", "test-pass")
		}
		if updateHeader {
			req.Header.Set("X-WRS-Update", "1")
		}
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		if res.Code != wantCode {
			t.Fatalf("%s status = %d, want %d (%s)", method, res.Code, wantCode, res.Body)
		}
		if wantState != "" {
			var body struct{ State string }
			if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil || body.State != wantState {
				t.Fatalf("%s response = %s, want state %q", method, res.Body, wantState)
			}
		}
	}

	request(http.MethodGet, false, false, http.StatusUnauthorized, "")
	request(http.MethodPost, false, true, http.StatusUnauthorized, "")
	request(http.MethodPost, true, false, http.StatusForbidden, "")
	request(http.MethodGet, true, false, http.StatusOK, "idle")
	request(http.MethodPost, true, true, http.StatusAccepted, "running")
	request(http.MethodPost, true, true, http.StatusConflict, "")
	request(http.MethodGet, true, false, http.StatusOK, "running")

	if err := os.WriteFile(filepath.Join(dir, "status"), []byte("updated\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "pending")); err != nil {
		t.Fatal(err)
	}
	request(http.MethodGet, true, false, http.StatusOK, "updated")
	request(http.MethodPost, true, true, http.StatusAccepted, "running")

	mux = http.NewServeMux()
	s.updateRoutes(mux, "")
	request(http.MethodGet, true, false, http.StatusOK, "disabled")
	request(http.MethodPost, true, true, http.StatusServiceUnavailable, "")
}
