package wol

import (
	"bytes"
	"golang.org/x/net/ipv4"
	"net"
	"testing"
)

func TestBuildMagicPacket(t *testing.T) {
	pkt, err := BuildMagicPacket("AA:BB:CC:DD:EE:FF")
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) != 102 {
		t.Fatalf("长度 = %d，期望 102", len(pkt))
	}
	want := []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	if !bytes.Equal(pkt[:6], want) {
		t.Fatal("前缀不是 6×0xFF")
	}
	mac := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	for i := 0; i < 16; i++ {
		off := 6 + i*6
		if !bytes.Equal(pkt[off:off+6], mac) {
			t.Fatalf("第 %d 段 MAC 错误", i)
		}
	}
}

func TestBuildMagicPacketInvalidMAC(t *testing.T) {
	if _, err := BuildMagicPacket("bad-mac"); err == nil {
		t.Fatal("无效 MAC 应报错")
	}
}

func TestWakeUsesLimitedBroadcastOnSelectedInterface(t *testing.T) {
	src := net.ParseIP("192.168.1.10")
	packet, err := BuildMagicPacket("aa:bb:cc:dd:ee:ff")
	if err != nil {
		t.Fatal(err)
	}
	called := false
	err = writeBroadcast(packet, 7, src, func(payload []byte, cm *ipv4.ControlMessage, dst net.Addr) (int, error) {
		called = true
		if !bytes.Equal(payload, packet) || cm.IfIndex != 7 || !cm.Src.Equal(src) || dst.String() != "255.255.255.255:9" {
			t.Fatalf("incorrect WOL broadcast: %v via %v", dst, cm)
		}
		return len(payload), nil
	})
	if err != nil || !called {
		t.Fatalf("broadcast not sent: %v", err)
	}
}
