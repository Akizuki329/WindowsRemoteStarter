package config

import (
	"strings"
	"testing"
)

func TestDesktopTargetValidation(t *testing.T) {
	const mac = "AA-BB-CC-DD-EE-FF"
	for _, tc := range []struct {
		ip, pin, user string
		valid         bool
	}{
		{"192.168.1.2", strings.Repeat("AB", 32), "admin", true},
		{"192.168.2.2", strings.Repeat("AB", 32), "admin", false},
		{"127.0.0.1", strings.Repeat("AB", 32), "admin", false},
		{"192.168.1.2", strings.Repeat("AB", 20), "admin", false},
		{"192.168.1.2", strings.Repeat("AB", 32), "unknown", false},
	} {
		var c Config
		c.Auth.Users = map[string]string{"admin": "configured"}
		c.Desktop = DesktopConfig{AllowedNetworks: []string{"192.168.1.0/24"}, Hosts: map[string]DesktopHost{mac: {Address: tc.ip, Fingerprint: tc.pin, Users: []string{tc.user}}}}
		if err := c.validateDesktop(); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
		if tc.valid && c.Desktop.Hosts["aa:bb:cc:dd:ee:ff"].Fingerprint != strings.TrimSuffix(strings.Repeat("ab:", 32), ":") {
			t.Error("incorrect normalized target")
		}
	}
}
