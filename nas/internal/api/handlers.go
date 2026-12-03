package api

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"wrs-nas/internal/config"
	"wrs-nas/internal/pusher"
	"wrs-nas/internal/registry"
	"wrs-nas/internal/wol"
)

// registerBody 主机报备请求体。
type registerBody struct {
	Protocol int                  `json:"protocol"`
	MAC      string               `json:"mac"`
	Host     registry.HostInfo    `json:"host"`
	Network  registry.NetworkInfo `json:"network"`
}

// handleRegister 主机报备（mTLS）：证书 CN 即主机身份，动态建档驻留内存。
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	certMAC, err := s.requireHostCert(r)
	if err != nil {
		writeErr(w, http.StatusForbidden, codeInvalidCert, err.Error())
		return
	}
	var body registerBody
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, codeBadParam, "请求体解析失败: "+err.Error())
		return
	}
	// 请求体 MAC 与证书 CN 必须一致（缺省时以证书为准）
	if body.MAC != "" && config.NormalizeMAC(body.MAC) != certMAC {
		writeErr(w, http.StatusForbidden, codeInvalidCert, "请求体 MAC 与证书身份不一致")
		return
	}
	if err := s.reg.Register(certMAC, registry.RegisterRequest{
		Host:    body.Host,
		Network: body.Network,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, codeBadParam, err.Error())
		return
	}
	go s.flushQueued(certMAC)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"heartbeat_interval_s": s.cfg.HeartbeatIntervalS,
		"server_time":          timeNowRFC3339(),
	})
}

// handleHeartbeat 心跳（mTLS）：证书 CN 与路径 MAC 必须一致。
func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	certMAC, err := s.requireHostCert(r)
	if err != nil {
		writeErr(w, http.StatusForbidden, codeInvalidCert, err.Error())
		return
	}
	pathMAC := config.NormalizeMAC(r.PathValue("mac"))
	if pathMAC != certMAC {
		writeErr(w, http.StatusForbidden, codeInvalidCert, "路径 MAC 与证书身份不一致")
		return
	}
	if err := s.reg.Heartbeat(pathMAC); err != nil {
		writeErr(w, http.StatusForbidden, codeHostNotFound, err.Error())
		return
	}
	go s.flushQueued(pathMAC)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleShutdown 下发关机/重启命令（Basic Auth）。下发成功后不自动改状态——
// 由前端「刷新」主动探测确认结果（主机无回应即已关机）。
func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	e := s.reg.Get(mac)
	if e == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机尚未报备")
		return
	}
	addr, ok := e.ListenAddr()
	if !ok {
		writeErr(w, http.StatusConflict, codeHostOffline, "主机当前离线")
		return
	}
	var body struct {
		Reboot bool `json:"reboot"`
	}
	_ = decodeBody(r, &body)
	cmdID := newCmdID()
	msg := pusher.ShutdownMessage{CmdID: cmdID, Reboot: body.Reboot, TS: time.Now().Unix()}
	status, err := s.pusher.SendShutdown(addr, msg)
	if err != nil {
		writeErr(w, http.StatusBadGateway, codePushFailed, "下发关机命令失败: "+err.Error())
		return
	}
	if status != pusher.AckOK {
		writeErr(w, http.StatusBadGateway, codePushFailed,
			fmt.Sprintf("主机处理失败（ACK 状态码 %d）", status))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "cmd_id": cmdID,
		"msg": "关机命令已送达，点击「刷新」确认结果（主机无回应即已关机）",
	})
}

// handleRefreshHost 主动探测单台主机（Basic Auth）：ping 通 → online，不通 → offline。
func (s *Server) handleRefreshHost(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	e := s.reg.Get(mac)
	if e == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机尚未报备")
		return
	}
	addr, ok := e.ListenAddr()
	if !ok {
		// 无监听地址（未报备过 IP/端口）→ 直接置离线
		_ = s.reg.MarkOffline(mac)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "offline", "probed": false})
		return
	}
	if err := s.pusher.Ping(addr); err != nil {
		// 无回应：置离线（可能已关机）
		s.reg.MarkOffline(mac)
		log.Printf("探测 %s 失败（视为离线）: %v", mac, err)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "offline", "probed": true})
		return
	}
	// 有回应：更新在线状态
	_ = s.reg.Heartbeat(mac)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "online", "probed": true})
}

// handleDeleteHost 主动删除主机记录（前端管理操作）。
func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	if !s.reg.Remove(mac) {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "主机不存在")
		return
	}
	s.queue.Delete(mac) // 配套清理该主机的暂存密码（清零销毁）
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleListHosts 主机列表（动态注册的主机）。
func (s *Server) handleListHosts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hosts": s.reg.View()})
}

// handleWake 发送 WOL 亮机命令。
// MAC 由前端输入；若该 MAC 曾报备过则用其历史 IP 定向发送，否则广播。
func (s *Server) handleWake(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	if mac == "" {
		writeErr(w, http.StatusBadRequest, codeBadParam, "MAC 不能为空")
		return
	}
	packet, err := wol.BuildMagicPacket(mac)
	if err != nil {
		writeErr(w, http.StatusBadRequest, codeBadParam, err.Error())
		return
	}
	target := ""
	if e := s.reg.Get(mac); e != nil {
		target = e.LastIP() // 报备过的用历史 IP 定向
	}
	if err := wol.Send(packet, target); err != nil {
		writeErr(w, http.StatusInternalServerError, codeBadParam, err.Error())
		return
	}
	if err := s.reg.SetPendingOnline(mac); err != nil {
		writeErr(w, http.StatusInternalServerError, codeBadParam, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "pending_online"})
}
