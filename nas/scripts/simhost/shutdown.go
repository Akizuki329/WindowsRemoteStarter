package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"
)

// handleShutdown 模拟关机命令：回 ACK 后打日志（真实 Windows 服务在 ACK 后调用 InitiateSystemShutdownEx）。
func handleShutdown(w http.ResponseWriter, r *http.Request) {
	var msg struct {
		CmdID  string `json:"cmd_id"`
		Reboot bool   `json:"reboot"`
		TS     int64  `json:"ts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	action := "关机"
	if msg.Reboot {
		action = "重启"
	}
	log.Printf(">>> 收到%s命令: cmd_id=%s ts=%d（真实主机将调用 InitiateSystemShutdownEx）", action, msg.CmdID, msg.TS)
	_ = json.NewEncoder(w).Encode(map[string]any{"cmd_id": msg.CmdID, "status": 0})
	log.Printf("<<< 已回 ACK（%s命令，cmd_id=%s）", action, msg.CmdID)
}

// handleStop 模拟服务急停：回 ACK 后整个进程退出（真实 Windows 服务走 SCM 正常停止，不触发失败重启）。
func handleStop(w http.ResponseWriter, r *http.Request) {
	var msg struct {
		CmdID string `json:"cmd_id"`
		TS    int64  `json:"ts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	log.Printf(">>> 收到急停命令: cmd_id=%s ts=%d（真实服务将经 SCM 正常停止整个进程）", msg.CmdID, msg.TS)
	_ = json.NewEncoder(w).Encode(map[string]any{"cmd_id": msg.CmdID, "status": 0})
	log.Printf("<<< 已回 ACK（cmd_id=%s），0.5s 后进程退出", msg.CmdID)
	go func() {
		time.Sleep(500 * time.Millisecond) // 留时间把 ACK 送出去
		log.Printf("simhost 已停止（模拟服务整体退出）")
		os.Exit(0)
	}()
}

// handlePing 主动探测：存活即回 ok，并打印协商的 TLS 版本（联调观察用）。
func handlePing(w http.ResponseWriter, r *http.Request) {
	if r.TLS != nil {
		ver := "未知"
		switch r.TLS.Version {
		case tls.VersionTLS13:
			ver = "TLS 1.3"
		case tls.VersionTLS12:
			ver = "TLS 1.2"
		}
		log.Printf("Ping 到达，协商版本：%s（0x%04x）", ver, r.TLS.Version)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}
