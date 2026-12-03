package api

import (
	"net/http"

	"wrs-nas/internal/config"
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
