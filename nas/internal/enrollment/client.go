// Package enrollment provides the enrollment client used by the diagnostic tools.
package enrollment

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func Request(nas, mac, hostname, csr, ip string) (certPEM, caPEM []byte, err error) {
	endpoint, err := url.Parse(nas)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return nil, nil, fmt.Errorf("证书申请需要 HTTPS NAS 地址")
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	body, _ := json.Marshal(map[string]any{
		"protocol": 1,
		"mac":      mac,
		"hostname": hostname,
		"csr_pem":  csr,
		"ips":      []string{ip},
	})
	resp, err := client.Post(strings.TrimRight(nas, "/")+"/api/v1/hosts/enroll",
		"application/json", strings.NewReader(string(body)))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	var result struct {
		CertPEM string `json:"cert_pem"`
		CAPEM   string `json:"ca_pem"`
		Msg     string `json:"msg"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK || result.CertPEM == "" || result.CAPEM == "" {
		return nil, nil, fmt.Errorf("HTTP %d %s", resp.StatusCode, result.Msg)
	}
	return []byte(result.CertPEM), []byte(result.CAPEM), nil
}
