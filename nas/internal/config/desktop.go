package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

type DesktopConfig struct {
	AllowedNetworks []string               `yaml:"allowed_networks,omitempty"`
	Hosts           map[string]DesktopHost `yaml:"hosts,omitempty"`
}

type DesktopHost struct {
	Address     string   `yaml:"address"`
	Fingerprint string   `yaml:"fingerprint"`
	Users       []string `yaml:"users"`
}

func (c *Config) validateDesktop() error {
	var networks []netip.Prefix
	for _, raw := range c.Desktop.AllowedNetworks {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("desktop.allowed_networks: %w", err)
		}
		networks = append(networks, prefix)
	}
	hosts := make(map[string]DesktopHost)
	for raw, h := range c.Desktop.Hosts {
		mac, err := net.ParseMAC(raw)
		if err != nil || len(mac) != 6 {
			return fmt.Errorf("desktop: invalid MAC %q", raw)
		}
		key := mac.String()
		if _, ok := hosts[key]; ok {
			return fmt.Errorf("desktop: duplicate MAC %s", key)
		}
		addr, err := netip.ParseAddr(h.Address)
		allowed := false
		for _, n := range networks {
			if n.Contains(addr) {
				allowed = true
				break
			}
		}
		if err != nil || !allowed || !addr.IsPrivate() {
			return fmt.Errorf("desktop %s: address must be a private IP inside allowed_networks", key)
		}
		pin, err := NormalizeFingerprint(h.Fingerprint)
		if err != nil {
			return fmt.Errorf("desktop %s: %w", key, err)
		}
		h.Fingerprint = pin
		if len(h.Users) == 0 {
			return fmt.Errorf("desktop %s: users required", key)
		}
		for _, user := range h.Users {
			if _, ok := c.Auth.Users[user]; !ok {
				return fmt.Errorf("desktop %s: unknown user %q", key, user)
			}
		}
		hosts[key] = h
	}
	c.Desktop.Hosts = hosts
	return nil
}

func NormalizeFingerprint(raw string) (string, error) {
	digest, err := hex.DecodeString(strings.ReplaceAll(raw, ":", ""))
	if err != nil || len(digest) != 32 {
		return "", fmt.Errorf("expected SHA-256 fingerprint")
	}
	parts := make([]string, len(digest))
	for i, b := range digest {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, ":"), nil
}
