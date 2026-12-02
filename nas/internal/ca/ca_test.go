package ca

import (
	"testing"
	"time"

	"wrs-nas/internal/testutil"
)

func TestLoadBytesAndSign(t *testing.T) {
	mini := testutil.NewMiniCA(t)
	m, err := LoadBytes(mini.CertPEM, mini.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if m.Pool() == nil || len(m.CARawPEM()) == 0 {
		t.Fatal("CA 池或 PEM 缺失")
	}
	csrPEM, _ := mini.GenCSR(t, "aa:bb:cc:dd:ee:ff", "192.168.1.50")
	certPEM, err := m.SignHostCSR(csrPEM, "aa:bb:cc:dd:ee:ff", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(certPEM) == 0 {
		t.Fatal("签发结果为空")
	}
}

func TestSignHostCSRCNMismatch(t *testing.T) {
	mini := testutil.NewMiniCA(t)
	m, err := LoadBytes(mini.CertPEM, mini.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, _ := mini.GenCSR(t, "aa:bb:cc:dd:ee:ff")
	if _, err := m.SignHostCSR(csrPEM, "11:22:33:44:55:66", nil, time.Hour); err == nil {
		t.Fatal("CN 与 MAC 不一致应报错")
	}
}

func TestSignHostCSRBadPEM(t *testing.T) {
	mini := testutil.NewMiniCA(t)
	m, err := LoadBytes(mini.CertPEM, mini.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SignHostCSR([]byte("not-a-pem"), "aa:bb:cc:dd:ee:ff", nil, time.Hour); err == nil {
		t.Fatal("非法 PEM 应报错")
	}
}
