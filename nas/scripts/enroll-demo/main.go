// enroll-demo 最小化的「密钥申请」演示程序（Linux 侧跑通证书申请全流程）。
// Windows 侧服务可将其作为参考实现：本程序只做"申请"这一件事，无报备/监听等额外逻辑。
//
// 使用系统信任的 HTTPS 连接。
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"wrs-nas/internal/enrollment"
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

// enroll 提交 CSR，返回签发的证书、私钥及 CA。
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

	certPEM, caPEM, err = enrollment.Request(nas,
		mac, "enroll-demo", string(csrPEM), localIP)
	if err != nil {
		log.Fatalf("证书申请失败: %v", err)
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
	log.Println("✅ 证书已签发，链校验与 CN 校验均成功")
	return certPEM, keyPEM, caPEM
}

// deriveHostURL 从管理端口地址推导主机端口地址（同主机，端口替换为 8444）。
func deriveHostURL(nas string) string {
	if i := strings.LastIndex(nas, ":"); i > 5 { // "https://" 之后的冒号
		return nas[:i] + ":8444"
	}
	return nas + ":8444"
}
