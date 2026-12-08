package desktop

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// Check the certificate before handing credentials to guacd. guacd also pins
// the peer on its own connection. The initial X.224 exchange requests NLA.
func verifyIdentity(ctx context.Context, dial DialContext, address, pin string) error {
	c, err := dial(ctx, "tcp", net.JoinHostPort(address, "3389"))
	if err != nil {
		return errors.New("rdp_unreachable")
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	// TPKT, X.224 Connection Request, RDP_NEG_REQ (PROTOCOL_HYBRID).
	request := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 2, 0, 0, 0}
	if _, err = c.Write(request); err != nil {
		return errors.New("rdp_connection_failed")
	}
	var reply [19]byte
	if _, err = io.ReadFull(c, reply[:]); err != nil || reply[0] != 3 || binary.BigEndian.Uint16(reply[2:4]) != 19 || reply[5] != 0xd0 || reply[11] != 2 || binary.LittleEndian.Uint32(reply[15:]) != 2 {
		return errors.New("rdp_connection_failed")
	}
	expected := strings.ReplaceAll(pin, ":", "")
	peer := tls.Client(c, &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Self-signed RDP certificates are authenticated by the configured DER pin.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			digest := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if !strings.EqualFold(hex.EncodeToString(digest[:]), expected) {
				return errors.New("rdp_identity_mismatch")
			}
			return nil
		},
	})
	if err = peer.HandshakeContext(ctx); err != nil {
		if err.Error() == "rdp_identity_mismatch" {
			return err
		}
		return errors.New("rdp_connection_failed")
	}
	return nil
}
