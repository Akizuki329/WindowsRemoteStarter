package api

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"

	"net"
	"net/http"
	"time"

	"wrs-nas/internal/config"
	"wrs-nas/internal/registry"
)

// enrollBody 主机证书申请请求体。
type enrollBody struct {
	Protocol int      `json:"protocol"`
	MAC      string   `json:"mac"`
	Hostname string   `json:"hostname"`
	CSRPEM   string   `json:"csr_pem"`
	IPs      []string `json:"ips"`
}

func keyID(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

func (s *Server) SaveState() error {
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	return s.saveStateLocked(s.reg.Snapshot())
}

func (s *Server) saveStateLocked(entries []registry.PersistedEntry) error {
	path := s.cfg.StateFile
	if path == "" {
		return nil
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return atomicSave(path, data)
}

func atomicSave(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".wrs-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var body enrollBody
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, codeBadParam, "请求体解析失败: "+err.Error())
		return
	}
	mac := config.NormalizeMAC(body.MAC)
	parsedMAC, err := net.ParseMAC(mac)
	if err != nil || len(parsedMAC) != 6 || parsedMAC.String() != mac || body.CSRPEM == "" {
		writeErr(w, http.StatusBadRequest, codeBadParam, "需要有效的 48 位 MAC 和 CSR")
		return
	}
	validity := time.Duration(s.cfg.HostCertValidityS) * time.Second
	certPEM, err := s.caMgr.SignHostCSR([]byte(body.CSRPEM), mac, validity)
	if err != nil {
		writeErr(w, http.StatusBadRequest, codeBadParam, "签发失败: "+err.Error())
		return
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		writeErr(w, 500, codeBadParam, err.Error())
		return
	}
	key := keyID(cert.RawSubjectPublicKeyInfo)
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	old := s.reg.Get(mac)
	if old != nil && old.IdentityKey() == "" && old.ListenPortValue() > 0 {
		writeErr(w, http.StatusConflict, codeNotEnrolled, "旧主机记录缺少公钥，请先在管理页删除旧记录")
		return
	}
	if old != nil && old.IdentityKey() != "" && old.IdentityKey() != key {
		writeErr(w, 409, codeNotEnrolled, "此 MAC 已绑定其他公钥，如需重新登记请先删除主机")
		return
	}
	if old == nil || old.IdentityKey() == "" {
		s.reg.Bind(mac, key)
		if err := s.saveStateLocked(s.reg.Snapshot()); err != nil {
			if old == nil {
				s.reg.Remove(mac)
			} else {
				s.reg.Bind(mac, "")
			}
			writeErr(w, 500, codeBadParam, "主机绑定保存失败")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nas_control_key": keyID(s.selfCert.Leaf.RawSubjectPublicKeyInfo), "ok": true, "state": "approved", "cert_pem": string(certPEM), "ca_pem": string(s.caMgr.CARawPEM()),
	})
}

// timeNowRFC3339 当前 UTC 时间字符串。
func timeNowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}
