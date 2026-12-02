package wol

import (
	"bytes"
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
