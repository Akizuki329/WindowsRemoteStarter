package main

import (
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

// handlePing 主动探测：存活即回 ok。
func handlePing(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}
