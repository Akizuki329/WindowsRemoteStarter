package api

import (
	"net"
	"net/http"
	"time"

	"wrs-nas/internal/config"
	"wrs-nas/internal/enrollment"
)

// enrollBody 主机证书申请请求体。
type enrollBody struct {
	Protocol int      `json:"protocol"`
	MAC      string   `json:"mac"`
	Hostname string   `json:"hostname"`
	CSRPEM   string   `json:"csr_pem"`
	IPs      []string `json:"ips"`
}

// handleEnroll 主机证书申请（长轮询）：
// 首次申请无客户端证书，挂起等待前端审批；已批准的主机重试时幂等取回证书。
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var body enrollBody
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, codeBadParam, "请求体解析失败: "+err.Error())
		return
	}
	mac := config.NormalizeMAC(body.MAC)
	if mac == "" || body.CSRPEM == "" {
		writeErr(w, http.StatusBadRequest, codeBadParam, "mac 与 csr_pem 不能为空")
		return
	}
	e := s.enroll.Submit(mac, body.Hostname, []byte(body.CSRPEM), body.IPs)

	// 已批准：幂等直接返回证书（主机重试场景）
	if st := s.enroll.StateOf(mac); st == enrollment.StateApproved {
		certPEM, caPEM, _ := s.enroll.CertOf(mac)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"state":    "approved",
			"cert_pem": string(certPEM),
			"ca_pem":   string(caPEM),
		})
		return
	}
	// 已拒绝：直接告知
	if st := s.enroll.StateOf(mac); st == enrollment.StateRejected {
		writeErr(w, http.StatusForbidden, codeNotEnrolled, "证书申请已被拒绝")
		return
	}

	// 挂起等待审批（长轮询窗口）
	timeout := time.Duration(s.cfg.EnrollTimeoutS) * time.Second
	select {
	case res := <-e.ResultCh:
		if res.Approved {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":       true,
				"state":    "approved",
				"cert_pem": string(res.CertPEM),
				"ca_pem":   string(res.CAPEM),
			})
		} else {
			writeErr(w, http.StatusForbidden, codeNotEnrolled, "证书申请已被拒绝")
		}
	case <-time.After(timeout):
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ok": true, "state": "pending", "msg": "等待管理员审批，稍后重试",
		})
	case <-r.Context().Done():
	}
}

// handleListEnrollments 前端审批列表。
func (s *Server) handleListEnrollments(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enrollments": s.enroll.List()})
}

// handleApprove 批准申请：签发主机证书并下发。
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	e := s.enroll.Get(mac)
	if e == nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, "申请不存在")
		return
	}
	fallbackIPs := parseIPs(e.IPs)
	validity := time.Duration(s.cfg.HostCertValidityS) * time.Second
	certPEM, err := s.caMgr.SignHostCSR(e.CSR, mac, fallbackIPs, validity)
	if err != nil {
		writeErr(w, http.StatusBadRequest, codeBadParam, "签发失败: "+err.Error())
		return
	}
	if _, err := s.enroll.Approve(mac, certPEM, s.caMgr.CARawPEM()); err != nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "approved"})
}

// handleReject 拒绝申请。
func (s *Server) handleReject(w http.ResponseWriter, r *http.Request) {
	mac := config.NormalizeMAC(r.PathValue("mac"))
	if err := s.enroll.Reject(mac); err != nil {
		writeErr(w, http.StatusNotFound, codeHostNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "rejected"})
}

// parseIPs 解析 IP 字符串列表（签发证书 SAN 兜底用），非法项忽略。
func parseIPs(list []string) []net.IP {
	out := make([]net.IP, 0, len(list))
	for _, s := range list {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

// timeNowRFC3339 当前 UTC 时间字符串。
func timeNowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}
