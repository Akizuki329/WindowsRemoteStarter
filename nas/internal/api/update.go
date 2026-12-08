package api

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// The container entrypoint owns the build and switch. The API only queues a
// fixed update request and exposes the entrypoint's status.
func (s *Server) updateRoutes(mux *http.ServeMux, dir string) {
	const path = "/api/v1/nas/update"
	pending := filepath.Join(dir, "pending")
	mux.Handle("GET "+path, s.basicAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		state := "disabled"
		if dir != "" {
			state = "idle"
			switch _, err := os.Stat(pending); {
			case err == nil:
				state = "running"
			case !errors.Is(err, fs.ErrNotExist):
				writeErr(w, http.StatusInternalServerError, 0, "无法读取更新状态")
				return
			default:
				data, err := os.ReadFile(filepath.Join(dir, "status"))
				if err == nil {
					state = strings.TrimSpace(string(data))
				} else if !errors.Is(err, fs.ErrNotExist) {
					writeErr(w, http.StatusInternalServerError, 0, "无法读取更新状态")
					return
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"state": state})
	})))
	mux.Handle("POST "+path, s.basicAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Cross-origin forms cannot set this header, and WRS does not grant CORS.
		if r.Header.Get("X-WRS-Update") != "1" {
			writeErr(w, http.StatusForbidden, codeBadParam, "需要更新请求头")
			return
		}
		if dir == "" {
			writeErr(w, http.StatusServiceUnavailable, 0, "当前部署未启用网页更新")
			return
		}
		switch err := os.Mkdir(pending, 0700); {
		case errors.Is(err, fs.ErrExist):
			writeErr(w, http.StatusConflict, 0, "更新正在进行")
		case err != nil:
			writeErr(w, http.StatusInternalServerError, 0, "无法提交更新请求")
		default:
			writeJSON(w, http.StatusAccepted, map[string]string{"state": "running"})
		}
	})))
}
