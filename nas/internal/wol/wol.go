// Package wol 构造并发送 WOL 魔术包。
package wol

import (
	"fmt"
	"net"
	"strings"
)

const port = 9

// BuildMagicPacket 构造魔术包：6×0xFF + 16×MAC。
func BuildMagicPacket(mac string) ([]byte, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return nil, fmt.Errorf("无效 MAC %q: %w", mac, err)
	}
	pkt := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		pkt = append(pkt, 0xFF)
	}
	for i := 0; i < 16; i++ {
		pkt = append(pkt, hw...)
	}
	return pkt, nil
}

// Send 将魔术包经 UDP:9 发出；target 为空时发往全局广播地址。
func Send(packet []byte, target string) error {
	dst := "255.255.255.255:9"
	if t := strings.TrimSpace(target); t != "" {
		dst = net.JoinHostPort(t, fmt.Sprintf("%d", port))
	}
	conn, err := net.Dial("udp", dst)
	if err != nil {
		return fmt.Errorf("创建 UDP 连接失败: %w", err)
	}
	defer conn.Close()
	n, err := conn.Write(packet)
	if err != nil {
		return fmt.Errorf("发送魔术包失败: %w", err)
	}
	if n != len(packet) {
		return fmt.Errorf("魔术包发送不完整: %d/%d", n, len(packet))
	}
	return nil
}
