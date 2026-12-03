package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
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
