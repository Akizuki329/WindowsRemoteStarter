// Package wol 构造并发送 WOL 魔术包。
package wol

import (
	"errors"
	"fmt"
	"io"
	"net"

	"golang.org/x/net/ipv4"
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

// Send broadcasts once per active IPv4 broadcast interface. Pinning each
// datagram to its egress interface also works on multi-homed Linux NASes.
func Send(packet []byte) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("枚举 WOL 广播接口: %w", err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return fmt.Errorf("创建 WOL 广播套接字: %w", err)
	}
	defer conn.Close()
	socket := ipv4.NewPacketConn(conn)
	var failures []error
	sent := false
	for _, iface := range interfaces {
		if iface.Flags&(net.FlagUp|net.FlagBroadcast) != net.FlagUp|net.FlagBroadcast || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", iface.Name, err))
			continue
		}
		src := interfaceIPv4(addrs)
		if src == nil {
			continue
		}
		err = writeBroadcast(packet, iface.Index, src, socket.WriteTo)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", iface.Name, err))
			continue
		}
		sent = true
	}
	if sent {
		return nil
	}
	if len(failures) > 0 {
		return fmt.Errorf("WOL 广播失败: %w", errors.Join(failures...))
	}
	return errors.New("没有可用的 IPv4 广播接口")
}

func interfaceIPv4(addrs []net.Addr) net.IP {
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok {
			if ip := ipNet.IP.To4(); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				return ip
			}
		}
	}
	return nil
}

func writeBroadcast(packet []byte, index int, src net.IP, write func([]byte, *ipv4.ControlMessage, net.Addr) (int, error)) error {
	n, err := write(packet, &ipv4.ControlMessage{IfIndex: index, Src: src}, &net.UDPAddr{IP: net.IPv4bcast, Port: port})
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}
