// enroll-demo 最小化的「密钥申请」演示程序（Linux 侧跑通证书申请全流程）。
// Windows 侧服务可将其作为参考实现：本程序只做"申请"这一件事，无报备/监听等额外逻辑。
//
// 流程：
//  1. 生成 ECDSA P-256 密钥对与 CSR（CN = 主机 MAC，含 IP SAN）
//  2. POST /api/v1/hosts/enroll 发起申请（首次申请 TOFU：跳过 NAS 证书验证）
//  3. 长轮询等待管理员在网页前端「待审批主机」面板点批准（3s 重试）
//  4. 拿到签发证书 + CA → 校验证书链与 CN → 保存到本地（0600）
//  5. 用新证书发起一次 mTLS 报备，验证证书立即可用（-skip-verify 可跳过）
//
// 用法（在 nas/ 目录下）:
//
//	go run ./scripts/enroll-demo -nas https://127.0.0.1:8443 -mac AA:BB:CC:DD:EE:02
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	nas := flag.String("nas", "https://127.0.0.1:8443", "NAS 服务地址")
	mac := flag.String("mac", "", "主机 MAC（证书 CN，必填）")
	out := flag.String("out", "./enroll-demo-certs", "证书输出目录")
	skipVerify := flag.Bool("skip-verify", false, "跳过最后的 mTLS 报备验证步骤")
	flag.Parse()

	if *mac == "" {
		log.Fatal("必须指定 -mac（证书 CN）")
	}

	certPath := filepath.Join(*out, "cert.pem")
	keyPath := filepath.Join(*out, "key.pem")
	caPath := filepath.Join(*out, "ca.pem")

	var certPEM, keyPEM, caPEM []byte
	if fileExists(certPath) && fileExists(keyPath) && fileExists(caPath) {
		log.Printf("检测到已有证书（%s），跳过申请，直接验证", *out)
		certPEM, _ = os.ReadFile(certPath)
		keyPEM, _ = os.ReadFile(keyPath)
		caPEM, _ = os.ReadFile(caPath)
	} else {
		certPEM, keyPEM, caPEM = enroll(*nas, *mac)
		if err := os.MkdirAll(*out, 0o700); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
			log.Fatal(err)
		}
		log.Printf("证书已保存到 %s（cert.pem / key.pem / ca.pem）", *out)
	}

	printCertInfo(certPEM)
	if !*skipVerify {
		verifyRegister(deriveHostURL(*nas), *mac, certPEM, keyPEM, caPEM)
	}
	log.Println("✅ 密钥申请演示完成")
}

// enroll 发起申请并长轮询等待审批结果，返回证书/私钥/CA 的 PEM。
func enroll(nas, mac string) (certPEM, keyPEM, caPEM []byte) {
	// 1. 生成密钥对 + CSR（CN=MAC，IP SAN 含本机局域网地址）
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	localIP := detectLocalIP()
	csrTmpl := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: mac},
		IPAddresses: []net.IP{net.ParseIP(localIP)},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, key)
	if err != nil {
		log.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		log.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	// 2. 首次申请：本地尚无 NAS 的 CA，必须跳过服务器证书验证（TOFU）
	//    拿到下发的 CA 并校验通过后，后续通信才走严格 mTLS（见 verifyRegister）
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // 首次申请 TOFU
		},
		Timeout: 120 * time.Second,
	}

	log.Printf("向 %s 发起证书申请（MAC=%s）…", nas, mac)
	for attempt := 1; ; attempt++ {
		body, _ := json.Marshal(map[string]any{
			"protocol": 1,
			"mac":      mac,
			"hostname": "enroll-demo",
			"csr_pem":  string(csrPEM),
			"ips":      []string{localIP},
		})
		reqStart := time.Now()
		resp, err := client.Post(nas+"/api/v1/hosts/enroll",
			"application/json", strings.NewReader(string(body)))
		if err != nil {
			log.Printf("申请请求失败（3s 后重试）: %v", err)
			time.Sleep(3 * time.Second)
			continue
		}
		var out struct {
			OK      bool   `json:"ok"`
			State   string `json:"state"`
			CertPEM string `json:"cert_pem"`
			CAPEM   string `json:"ca_pem"`
			Msg     string `json:"msg"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()

		switch {
		case resp.StatusCode == http.StatusOK && out.CertPEM != "":
			certPEM, caPEM = []byte(out.CertPEM), []byte(out.CAPEM)
			if attempt == 1 && time.Since(reqStart) < time.Second {
				log.Println("ℹ️ 未经历审批等待：该 MAC 此前已获批准（审批记录仍在 NAS 内存中），幂等直接返回了已签发证书")
			}

		case resp.StatusCode == http.StatusAccepted:
			log.Printf("第 %d 次：申请待审批。请打开网页 %s 登录后，在「待审批主机」面板点【批准】（3s 后自动重试）",
				attempt, nas)
			time.Sleep(3 * time.Second)
			continue

		case resp.StatusCode == http.StatusForbidden:
			log.Fatalf("申请被拒绝：%s", out.Msg)

		default:
			log.Printf("异常应答（3s 后重试）: HTTP %d %s", resp.StatusCode, out.Msg)
			time.Sleep(3 * time.Second)
			continue
		}
		break
	}

	// 3. 校验下发的证书：必须由下发的 CA 签发且 CN 与 MAC 一致
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		log.Fatal("下发 CA 解析失败")
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		log.Fatal("下发证书 PEM 解析失败")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		log.Fatalf("证书链校验失败: %v", err)
	}
	if !strings.EqualFold(cert.Subject.CommonName, mac) {
		log.Fatalf("证书 CN(%q) 与 MAC(%q) 不一致", cert.Subject.CommonName, mac)
	}
	log.Println("✅ 证书审批通过，链校验与 CN 校验均成功")
	return certPEM, keyPEM, caPEM
}

// deriveHostURL 从管理端口地址推导主机端口地址（同主机，端口替换为 8444）。
func deriveHostURL(nas string) string {
	if i := strings.LastIndex(nas, ":"); i > 5 { // "https://" 之后的冒号
		return nas[:i] + ":8444"
	}
	return nas + ":8444"
}
