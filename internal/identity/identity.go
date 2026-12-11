// Package identity manages the long-lived cryptographic identity of this
// device and builds the TLS configurations used for all peer connections.
//
// Design:
//   - On first start a self-signed ECDSA P-256 certificate is generated
//     automatically and stored in the user's config directory.
//   - The device ID is the SHA-256 fingerprint of that certificate, so an ID
//     is cryptographically bound to a key pair and cannot be claimed by
//     anyone who does not hold the private key.
//   - Both sides authenticate with certificates (mutual TLS 1.3). Instead of
//     a CA, the sender pins the fingerprint it learned during discovery.
//   - A Short Authentication String (SAS) derived from the TLS session lets
//     users detect an active man-in-the-middle by comparing two codes.
package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"strings"
)

// Identity is this device's key material.
type Identity struct {
	Certificate tls.Certificate
	// Fingerprint is the lowercase hex SHA-256 of the DER certificate.
	Fingerprint string
	// Protection tells how the private key is stored on disk.
	Protection Protection
}

// Fingerprint returns the lowercase hex SHA-256 of a DER certificate.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// Short renders a fingerprint for humans, e.g. "A1B2-C3D4".
func Short(fp string) string {
	if len(fp) < 8 {
		return strings.ToUpper(fp)
	}
	s := strings.ToUpper(fp[:8])
	return s[:4] + "-" + s[4:]
}

// PeerFingerprint returns the fingerprint of the certificate the remote side
// presented. The TLS handshake has already proven possession of its key.
func PeerFingerprint(cs *tls.ConnectionState) (string, error) {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return "", errors.New("peer presented no certificate")
	}
	return Fingerprint(cs.PeerCertificates[0].Raw), nil
}

// ServerTLSConfig requires every client to present a certificate. No CA
// validation happens; callers authorise peers by fingerprint instead.
func ServerTLSConfig(id *Identity) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{id.Certificate},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		NextProtos:   []string{"http/1.1"},
	}
}

// ClientTLSConfig connects only to the server whose certificate matches
// expectedFP (certificate pinning).
func ClientTLSConfig(id *Identity, expectedFP string) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{id.Certificate},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
		// Standard chain/hostname verification is replaced by fingerprint
		// pinning in VerifyConnection below; there is no CA for LAN peers.
		InsecureSkipVerify: true, //nolint:gosec // pinned below
		VerifyConnection: func(cs tls.ConnectionState) error {
			got, err := PeerFingerprint(&cs)
			if err != nil {
				return err
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(expectedFP)) != 1 {
				return errors.New("peer certificate does not match the expected fingerprint")
			}
			return nil
		},
	}
}

const sasAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // 32 symbols, no I/O/0/1

// SAS derives a 40-bit Short Authentication String from the TLS session.
// Both ends of an honest connection compute the same value; a man-in-the-
// middle terminating two separate sessions cannot make them equal. 40 bits
// keep online grinding of the attacker's key share impractical.
func SAS(cs *tls.ConnectionState) (string, error) {
	if cs.Version != tls.VersionTLS13 {
		return "", errors.New("TLS 1.3 required")
	}
	km, err := cs.ExportKeyingMaterial("EXPORTER-klick-sas-v1", nil, 5)
	if err != nil {
		return "", err
	}
	var v uint64
	for _, b := range km {
		v = v<<8 | uint64(b)
	}
	out := make([]byte, 0, 9)
	for i := 0; i < 8; i++ {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, sasAlphabet[(v>>(35-5*uint(i)))&31])
	}
	return string(out), nil
}
