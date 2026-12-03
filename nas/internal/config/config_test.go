package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

// 所有可能影响测试的环境变量；每个用例开始前清空并在结束后恢复。
var wrsEnvKeys = []string{
	"WRS_LISTEN", "WRS_CERT_DIR", "WRS_TLS_CERT", "WRS_TLS_KEY", "WRS_CA_CERT", "WRS_CA_KEY",
	"WRS_NAS_HOST", "WRS_NAS_IP", "WRS_AUTO_CERTS",
	"WRS_ADMIN_USER", "WRS_ADMIN_PASSWORD", "WRS_ADMIN_PASSWORD_FILE",
	"WRS_ADMIN_PASSWORD_HASH", "WRS_ADMIN_PASSWORD_HASH_FILE",
	"WRS_ENROLL_TIMEOUT_S", "WRS_HOST_CERT_VALIDITY_S", "WRS_WAKE_TIMEOUT_S",
	"WRS_PASSWORD_TTL_S", "WRS_HOST_TTL_S", "WRS_HEARTBEAT_INTERVAL_S",
}

func clearEnv(t *testing.T) {
	t.Helper()
	for _, key := range wrsEnvKeys {
		key := key
		old, existed := os.LookupEnv(key)
		t.Cleanup(func() {
			if existed {
				_ = os.Setenv(key, old)
			} else {
				_ = os.Unsetenv(key)
			}
		})
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("清理环境变量 %s 失败: %v", key, err)
		}
	}
}

func missingConfigPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "config.yaml")
}

func mustHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("生成测试哈希失败: %v", err)
	}
	return string(hash)
}

func TestLoadFromEnvOnly(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	t.Setenv("WRS_CERT_DIR", dir)
	t.Setenv("WRS_ADMIN_USER", "boss")
	t.Setenv("WRS_ADMIN_PASSWORD", "s3cret!")

	cfg, err := Load(missingConfigPath(t))
	if err != nil {
		t.Fatalf("仅用环境变量加载失败: %v", err)
	}
	if cfg.Server.Listen != ":8443" {
		t.Errorf("默认监听地址 = %q, 期望 :8443", cfg.Server.Listen)
	}
	if got, want := cfg.Server.TLSCert, filepath.Join(dir, "nas.crt"); got != want {
		t.Errorf("TLSCert = %q, 期望 %q", got, want)
	}
	if got, want := cfg.CA.Key, filepath.Join(dir, "ca.key"); got != want {
		t.Errorf("CA key = %q, 期望 %q", got, want)
	}
	hash, ok := cfg.Auth.Users["boss"]
	if !ok {
		t.Fatalf("未找到用户 boss，当前用户: %v", cfg.Auth.Users)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("s3cret!")); err != nil {
		t.Errorf("明文密码未正确哈希: %v", err)
	}
	if _, ok := cfg.Auth.Users["admin"]; ok {
		t.Error("不应额外创建默认 admin 用户")
	}
}

func TestLoadPasswordFromFile(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "admin.pw")
	if err := os.WriteFile(pwFile, []byte("file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WRS_CERT_DIR", dir)
	t.Setenv("WRS_ADMIN_PASSWORD_FILE", pwFile)

	cfg, err := Load(missingConfigPath(t))
	if err != nil {
		t.Fatalf("从文件读取密码失败: %v", err)
	}
	hash := cfg.Auth.Users["admin"]
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("file-secret")); err != nil {
		t.Errorf("文件密码（应去掉行尾换行）未生效: %v", err)
	}
}

func TestAdminCredentialsConflicts(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	t.Setenv("WRS_CERT_DIR", dir)
	t.Setenv("WRS_ADMIN_PASSWORD", "plain")
	t.Setenv("WRS_ADMIN_PASSWORD_HASH", mustHash(t, "hash"))

	if _, err := Load(missingConfigPath(t)); err == nil || !strings.Contains(err.Error(), "只能设置一个") {
		t.Fatalf("明文与哈希同时设置应报错，实际: %v", err)
	}
}

func TestAdminUserWithoutSecret(t *testing.T) {
	clearEnv(t)
	t.Setenv("WRS_CERT_DIR", t.TempDir())
	t.Setenv("WRS_ADMIN_USER", "boss")

	if _, err := Load(missingConfigPath(t)); err == nil || !strings.Contains(err.Error(), "WRS_ADMIN_PASSWORD") {
		t.Fatalf("只设置用户名应报错并提示密码变量，实际: %v", err)
	}
}

func TestMissingCredentials(t *testing.T) {
	clearEnv(t)
	t.Setenv("WRS_CERT_DIR", t.TempDir())

	if _, err := Load(missingConfigPath(t)); err == nil || !strings.Contains(err.Error(), "WRS_ADMIN_PASSWORD") {
		t.Fatalf("缺少管理员凭据应报错，实际: %v", err)
	}
}

func TestYAMLConfigWithEnvOverride(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	raw := "server:\n  listen: \":9443\"\nauth:\n  users:\n    old: " + mustHash(t, "yaml-pass") + "\n"
	if err := os.WriteFile(yamlPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WRS_ADMIN_USER", "admin")
	t.Setenv("WRS_ADMIN_PASSWORD", "env-pass")

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("YAML + 环境变量加载失败: %v", err)
	}
	if cfg.Server.Listen != ":9443" {
		t.Errorf("listen = %q, 期望 YAML 中的 :9443", cfg.Server.Listen)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(cfg.Auth.Users["admin"]), []byte("env-pass")); err != nil {
		t.Errorf("环境变量密码应覆盖/新增 admin: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(cfg.Auth.Users["old"]), []byte("yaml-pass")); err != nil {
		t.Errorf("YAML 中的其他用户应保留: %v", err)
	}
}

func TestInvalidBcryptHashInYAML(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	raw := "auth:\n  users:\n    admin: \"$2a$10$REPLACE_WITH_BCRYPT_HASH\"\n"
	if err := os.WriteFile(yamlPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "bcrypt") {
		t.Fatalf("无效哈希应报错，实际: %v", err)
	}
}

func TestAutoCertsFromEnv(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	t.Setenv("WRS_CERT_DIR", dir)
	t.Setenv("WRS_AUTO_CERTS", "yes")
	t.Setenv("WRS_NAS_IP", "192.168.3.201,127.0.0.1")
	t.Setenv("WRS_NAS_HOST", "nas.local")
	t.Setenv("WRS_ADMIN_PASSWORD", "pw")

	cfg, err := Load(missingConfigPath(t))
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if !cfg.AutoCerts {
		t.Error("WRS_AUTO_CERTS=yes 应启用自动生成")
	}
	if got, want := cfg.Server.TLSKey, filepath.Join(dir, "nas.key"); got != want {
		t.Errorf("TLSKey = %q, 期望 %q", got, want)
	}
	if len(cfg.CertIPs) != 2 || cfg.CertIPs[0] != "192.168.3.201" {
		t.Errorf("CertIPs = %v", cfg.CertIPs)
	}

	t.Setenv("WRS_AUTO_CERTS", "maybe")
	if _, err := Load(missingConfigPath(t)); err == nil || !strings.Contains(err.Error(), "WRS_AUTO_CERTS") {
		t.Fatalf("非法布尔值应报错，实际: %v", err)
	}
}

func TestCustomCertPathsAndTimeouts(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	t.Setenv("WRS_CERT_DIR", filepath.Join(dir, "unused"))
	t.Setenv("WRS_TLS_CERT", filepath.Join(dir, "custom.crt"))
	t.Setenv("WRS_TLS_KEY", filepath.Join(dir, "custom.key"))
	t.Setenv("WRS_CA_CERT", filepath.Join(dir, "root.crt"))
	t.Setenv("WRS_CA_KEY", filepath.Join(dir, "root.key"))
	t.Setenv("WRS_ENROLL_TIMEOUT_S", "15")
	t.Setenv("WRS_ADMIN_PASSWORD", "pw")

	cfg, err := Load(missingConfigPath(t))
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if cfg.Server.TLSCert != filepath.Join(dir, "custom.crt") {
		t.Errorf("自定义证书路径未生效: %q", cfg.Server.TLSCert)
	}
	if cfg.EnrollTimeoutS != 15 {
		t.Errorf("EnrollTimeoutS = %d, 期望 15", cfg.EnrollTimeoutS)
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	t.Setenv("WRS_CERT_DIR", dir)
	t.Setenv("WRS_ADMIN_PASSWORD", "round-trip")
	t.Setenv("WRS_NAS_IP", "10.0.0.5")

	cfg, err := Load(missingConfigPath(t))
	if err != nil {
		t.Fatal(err)
	}
	out, err := cfg.Marshal()
	if err != nil {
		t.Fatalf("序列化配置失败: %v", err)
	}
	if strings.Contains(string(out), "round-trip") {
		t.Error("序列化结果不应包含明文密码")
	}

	var decoded map[string]any
	if err := yaml.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("序列化结果不是合法 YAML: %v", err)
	}

	// 清空环境变量后，仅用落盘配置也应能启动。
	clearEnv(t)
	cfgPath := filepath.Join(dir, "generated.yaml")
	if err := os.WriteFile(cfgPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("重新加载生成的配置失败: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(reloaded.Auth.Users["admin"]), []byte("round-trip")); err != nil {
		t.Errorf("往返后密码哈希不可用: %v", err)
	}
}
