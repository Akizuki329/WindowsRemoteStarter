// Package config 负责加载与校验 NAS 服务配置。
// 注意：主机信息不在配置文件中——主机由反向报备动态注册并驻留内存。
package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config NAS 服务配置。
type Config struct {
	Server struct {
		Listen  string `yaml:"listen"`   // HTTPS 监听地址
		TLSCert string `yaml:"tls_cert"` // 服务器证书（NAS 自身证书）
		TLSKey  string `yaml:"tls_key"`  // 服务器私钥
	} `yaml:"server"`
	CA struct {
		Cert string `yaml:"cert"` // 私有 CA 证书（签发主机证书用）
		Key  string `yaml:"key"`  // 私有 CA 私钥
	} `yaml:"ca"`
	Auth struct {
		Users map[string]string `yaml:"users"` // 前端 Basic Auth：用户名 -> bcrypt 哈希
	} `yaml:"auth"`

	EnrollTimeoutS     int `yaml:"enroll_timeout_s"`     // 申请长连接等待审批的窗口（秒）
	HostCertValidityS  int `yaml:"host_cert_validity_s"` // 签发主机证书有效期（秒），0=默认 1 年
	WakeTimeoutS       int `yaml:"wake_timeout_s"`       // 亮机后等待报备的超时（秒）
	PasswordTTLS       int `yaml:"password_ttl_s"`       // 暂存密码 TTL（秒）
	HostTTLS           int `yaml:"host_ttl_s"`           // 主机心跳 TTL（秒）
	HeartbeatIntervalS int `yaml:"heartbeat_interval_s"` // 下发给主机的心跳间隔建议（秒）
}

// NormalizeMAC 规范化 MAC 地址（小写、去空白、统一分隔符为冒号）。
func NormalizeMAC(mac string) string {
	s := strings.ToLower(strings.TrimSpace(mac))
	s = strings.ReplaceAll(s, "-", ":")
	return s
}

// Load 从 YAML 文件加载配置并应用默认值。
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}
	cfg := &Config{}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %w", err)
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Server.Listen == "" {
		c.Server.Listen = ":8443"
	}
	if c.EnrollTimeoutS == 0 {
		c.EnrollTimeoutS = 60
	}
	if c.HostCertValidityS == 0 {
		c.HostCertValidityS = 365 * 24 * 3600 // 1 年
	}
	if c.WakeTimeoutS == 0 {
		c.WakeTimeoutS = 300
	}
	if c.PasswordTTLS == 0 {
		c.PasswordTTLS = 300
	}
	if c.HostTTLS == 0 {
		c.HostTTLS = 120
	}
	if c.HeartbeatIntervalS == 0 {
		c.HeartbeatIntervalS = 60
	}
}

func (c *Config) validate() error {
	if c.Server.TLSCert == "" || c.Server.TLSKey == "" {
		return fmt.Errorf("必须配置 server.tls_cert 与 server.tls_key")
	}
	if c.CA.Cert == "" || c.CA.Key == "" {
		return fmt.Errorf("必须配置 ca.cert 与 ca.key（签发主机证书的私有 CA）")
	}
	if len(c.Auth.Users) == 0 {
		return fmt.Errorf("必须配置至少一个 Basic Auth 用户")
	}
	return nil
}
