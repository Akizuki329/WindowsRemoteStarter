package api

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWindowsPackage(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range []string{"WRSHostManager.exe", "WRSHostService.exe", "WRSProvider.dll", "WRS-release.psd1", "Update-WRS.ps1", "libcrypto-3-x64.dll", "libssl-3-x64.dll", "wrs-codesign.cer"} {
		f, err := z.Create("WRS-windows/" + name)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(f, "Version = 'V1.5-abc1234'")
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	var downloads, asset atomic.Int32
	asset.Store(42)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases" {
			fmt.Fprintf(w, `[
				{"published_at":"2026-12-01T00:00:00Z","assets":[{"id":1,"name":"NAS.tar.gz"}]},
				{"published_at":"2026-12-01T00:00:00Z","prerelease":true,"assets":[{"id":2,"name":"WRS-windows-v1.6-1234567.zip"}]},
				{"published_at":"2026-11-01T00:00:00Z","assets":[{"id":%d,"name":"WRS-windows-v1.5-abc1234.zip","size":%d}]},
				{"published_at":"2026-10-01T00:00:00Z","assets":[{"id":3,"name":"WRS-windows-v1.4-1234567.zip"}]}
			]`, asset.Load(), buf.Len())
			return
		}
		downloads.Add(1)
		if r.URL.Path != "/releases/assets/42" || r.Header.Get("Accept") != "application/octet-stream" {
			http.Error(w, "bad asset", 502)
			return
		}
		w.Write(buf.Bytes())
	}))
	defer upstream.Close()
	s := &Server{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/windows/{package}", s.windows.serve)
	mux.HandleFunc("GET /api/v1/version", s.handleVersion)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/"+path, nil))
		return w
	}
	const path = "windows/V1.5-abc1234.zip"
	if get(path).Code != 404 || s.windows.version() != "" {
		t.Fatal("empty cache advertised")
	}
	refresh := func() error { return s.windows.refresh(t.Context(), upstream.Client(), upstream.URL+"/releases") }
	for range 2 {
		if err := refresh(); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(get("version").Body.String(), `"windows_version":"V1.5-abc1234"`) {
		t.Fatal("missing Windows version")
	}
	for range 3 {
		if w := get(path); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), buf.Bytes()) {
			t.Fatal("incorrect package")
		}
	}
	if downloads.Load() != 1 || get("windows/V1.4-1234567.zip").Code != 404 {
		t.Fatal("unexpected download or stale version")
	}
	asset.Store(43)
	if refresh() == nil || get(path).Code != 200 {
		t.Fatal("failed refresh must preserve existing build")
	}
}
