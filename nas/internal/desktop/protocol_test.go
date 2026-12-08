package desktop

import (
	"bufio"
	"bytes"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestInstructionBoundaries(t *testing.T) {
	f := []string{"clipboard", "中文;,😀", ""}
	r := bufio.NewReader(iotest.OneByteReader(strings.NewReader(instruction(f...) + instruction("sync", "9"))))
	got, err := readInstruction(r)
	if err != nil || !slices.Equal(got, f) {
		t.Fatalf("got %q: %v", got, err)
	}
	got, err = readInstruction(r)
	if err != nil || got[0] != "sync" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"2097153.a;", "1.\xff;", "1.a!", "x.a;", "2.a"} {
		if _, err := readInstruction(bufio.NewReader(strings.NewReader(bad))); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestHandshakeRequiresPinAndPreservesFirstFrame(t *testing.T) {
	args := []string{"args", "VERSION_1_5_0", "password", "security", "username", "cert-fingerprints", "port", "hostname"}
	input := instruction(args...) + instruction("ready", "upstream-id") + instruction("sync", "9")
	r := bufio.NewReader(strings.NewReader(input))
	var out bytes.Buffer
	if err := handshake(r, &out, "192.168.1.2", "aa", Credentials{Username: "user", Password: "中文;,😀"}, 1280, 720); err != nil {
		t.Fatal(err)
	}
	expected := instruction("connect", "VERSION_1_1_0", "中文;,😀", "nla", "user", "sha256:aa", "3389", "192.168.1.2")
	if !strings.HasSuffix(out.String(), expected) {
		t.Fatal("wrong connect parameters")
	}
	if frame, err := readInstruction(r); err != nil || frame[0] != "sync" {
		t.Fatal(frame, err)
	}
	out.Reset()
	r = bufio.NewReader(strings.NewReader(instruction("args", "hostname", "password")))
	if err := handshake(r, &out, "host", "pin", Credentials{Password: "secret"}, 1280, 720); err == nil || strings.Contains(out.String(), "secret") {
		t.Fatal("failed open without pin capability")
	}
}
