package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestPortalSession(t *testing.T) {
	env := newTestEnv(t)
	defer env.front.Close()
	defer env.host.Close()
	s := env.server
	var cookie *http.Cookie
	call := func(method, url string, header bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, url, strings.NewReader(`{"username":"admin","password":"admin-pass","remember":true}`))
		if header {
			r.Header.Set("X-WRS", "1")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		s.FrontHandler().ServeHTTP(w, r)
		return w
	}
	const path = "/api/v1/session"
	w := call("POST", path, true)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	cookie = w.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.MaxAge != 2592000 || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("cookie flags")
	}
	if call("GET", "/api/v1/hosts", false).Code != 401 {
		t.Fatal("cookie without marker accepted")
	}
	if err := s.store.change(func(d *privateData) { d.Credentials[testMAC] = credential{"key", "win", "win-secret"} }); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.store.path)
	if err != nil || bytes.Contains(raw, []byte("win-secret")) || bytes.Contains(raw, []byte(cookie.Value)) {
		t.Fatal("private data exposed")
	}
	s.store, err = openStore(env.stateFile, s.cfg.Server.TLSKey)
	if err != nil || s.store.Credentials[testMAC].Pass != "win-secret" {
		t.Fatal("restore", err)
	}
	if call("GET", "/api/v1/hosts", true).Code != 200 {
		t.Fatal("session not restored")
	}
	if call("DELETE", path, true).Code != 200 || call("GET", "/api/v1/hosts", true).Code != 401 {
		t.Fatal("logout")
	}
}
