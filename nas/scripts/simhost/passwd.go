package main

import (
	"encoding/json"
	"log"
	"net/http"
)

// handlePassword 接收 NAS 反向下发的密码（NAS 证书已由 mTLS 层校验）。
func handlePassword(w http.ResponseWriter, r *http.Request) {
	var msg struct {
		CmdID    string `json:"cmd_id"`
		Username string `json:"username"`
		Password string `json:"password"`
		TS       int64  `json:"ts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	log.Printf(">>> 收到密码下发: cmd_id=%s username=%s 密码长度=%d ts=%d",
		msg.CmdID, msg.Username, len(msg.Password), msg.TS)
	_ = json.NewEncoder(w).Encode(map[string]any{"cmd_id": msg.CmdID, "status": 0})
	log.Printf("<<< 已回 ACK（cmd_id=%s）", msg.CmdID)
}
