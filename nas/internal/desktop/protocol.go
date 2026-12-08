// Package desktop connects a single authenticated browser to a local guacd.
package desktop

import (
	"bufio"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxInstruction = 2 << 20

var errProtocol = errors.New("invalid Guacamole instruction")

func instruction(fields ...string) string {
	var b strings.Builder
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(utf8.RuneCountInString(f)))
		b.WriteByte('.')
		b.WriteString(f)
	}
	b.WriteByte(';')
	return b.String()
}

// Lengths count Unicode code points. One reader spans handshake and streaming
// so that a buffered first display instruction survives the transition.
func readInstruction(r *bufio.Reader) ([]string, error) {
	var fields []string
	used := 0
	for len(fields) < 512 {
		count := 0
		for digits := 0; ; digits++ {
			c, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			used++
			if c == '.' && digits > 0 {
				break
			}
			if c < '0' || c > '9' || digits >= 7 {
				return nil, errProtocol
			}
			count = count*10 + int(c-'0')
		}
		if count > maxInstruction-used {
			return nil, errProtocol
		}
		var value strings.Builder
		for i := 0; i < count; i++ {
			c, n, err := r.ReadRune()
			if err != nil {
				return nil, err
			}
			if c == utf8.RuneError && n == 1 {
				return nil, errProtocol
			}
			used += n
			if used > maxInstruction {
				return nil, errProtocol
			}
			value.WriteRune(c)
		}
		fields = append(fields, value.String())
		sep, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if sep == ';' {
			return fields, nil
		}
		if sep != ',' {
			return nil, errProtocol
		}
	}
	return nil, errProtocol
}

type Credentials struct{ Username, Password, Domain string }

func handshake(r *bufio.Reader, w io.Writer, host, pin string, cred Credentials, width, height int) error {
	if _, err := io.WriteString(w, instruction("select", "rdp")); err != nil {
		return err
	}
	args, err := readInstruction(r)
	if err != nil {
		return err
	}
	if len(args) < 2 || args[0] != "args" {
		return errProtocol
	}
	values := map[string]string{
		"hostname": host, "port": "3389", "security": "nla",
		"cert-fingerprints": "sha256:" + pin, "ignore-cert": "false", "cert-tofu": "false",
		"username": cred.Username, "password": cred.Password, "domain": cred.Domain,
		"disable-audio": "true", "disable-auth": "false",
	}
	connect := []string{"connect"}
	seen := make(map[string]bool)
	for index, name := range args[1:] {
		seen[name] = true
		if index == 0 && strings.HasPrefix(name, "VERSION_") {
			if name == "VERSION_1_0_0" {
				connect = append(connect, name)
				continue
			}
			connect = append(connect, "VERSION_1_1_0")
		} else {
			connect = append(connect, values[name])
		}
	}
	for _, name := range []string{"hostname", "port", "security", "cert-fingerprints", "username", "password"} {
		if !seen[name] {
			return errProtocol
		}
	}
	for _, msg := range []string{instruction("size", strconv.Itoa(width), strconv.Itoa(height), "96"), instruction("audio"), instruction("video"), instruction("image", "image/png", "image/jpeg"), instruction(connect...)} {
		if _, err := io.WriteString(w, msg); err != nil {
			return err
		}
	}
	reply, err := readInstruction(r)
	if err != nil {
		return err
	}
	if reply[0] == "error" {
		return upstreamError(reply)
	}
	if len(reply) != 2 || reply[0] != "ready" {
		return errProtocol
	}
	return nil
}
func upstreamError(f []string) error {
	if len(f) >= 3 {
		if strings.Contains(strings.ToLower(f[1]), "certificate") {
			return errors.New("rdp_identity_mismatch")
		}
		switch f[2] {
		case "769", "771":
			return errors.New("rdp_auth_failed")
		}
	}
	return errors.New("rdp_connection_failed")
}
