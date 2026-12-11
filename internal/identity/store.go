package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Protection describes how the private key is stored at rest.
type Protection string

const (
	// ProtectedByKeychain: the key file is AES-256-GCM encrypted; the
	// wrapping key lives in the OS keychain.
	ProtectedByKeychain Protection = "keychain"
	// Unprotected: the key is a plain file readable by whoever can read the
	// user's files. Only used after explicit user consent.
	Unprotected Protection = "unprotected"
)

var (
	// ErrNeedsConsent: no keychain is available and nothing was written. The
	// caller must ask the user, then call Load again with allowUnprotected.
	ErrNeedsConsent = errors.New("no secure key storage available")
	// ErrKeyStoreUnavailable: an encrypted identity exists but the keychain
	// cannot be reached right now (locked, not running).
	ErrKeyStoreUnavailable = errors.New("secure key storage is unavailable")
	// ErrKeyLost: the keychain works but no longer holds the wrapping key, so
	// the encrypted identity is unrecoverable. Use Reset.
	ErrKeyLost = errors.New("the key protecting this identity is missing from the secure key storage")
)

const (
	certFile  = "identity-cert.pem"
	plainFile = "identity-key.pem"
	encFile   = "identity-key.enc"
)

var encMagic = []byte("KLICKKEY1")

// Load returns the device identity from dir, creating it on first use.
//
//   - New identity: protected by the keychain if possible; otherwise
//     ErrNeedsConsent unless allowUnprotected is true.
//   - Existing unprotected identity: migrated to keychain protection
//     automatically as soon as a keychain is available.
//   - Corrupt or tampered files are errors, never silently replaced.
func Load(dir string, ks KeyStore, allowUnprotected bool) (*Identity, error) {
	_, errEnc := os.Stat(filepath.Join(dir, encFile))
	_, errPlain := os.Stat(filepath.Join(dir, plainFile))
	_, errCert := os.Stat(filepath.Join(dir, certFile))
	switch {
	case errEnc == nil:
		return loadProtected(dir, ks)
	case errPlain == nil:
		return loadUnprotected(dir, ks)
	case errCert == nil:
		return nil, errors.New("identity is incomplete (certificate without key); reset the identity")
	default:
		return create(dir, ks, allowUnprotected)
	}
}

// Reset deletes the identity and its keychain entry. The device will get a
// new ID, so peers will see it as a different device.
func Reset(dir string, ks KeyStore) error {
	for _, f := range []string{certFile, plainFile, encFile} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	_ = ks.Delete()
	return nil
}

func create(dir string, ks KeyStore, allowUnprotected bool) (*Identity, error) {
	wrap := make([]byte, 32)
	if _, err := rand.Read(wrap); err != nil {
		return nil, err
	}
	protected := ks.Set(wrap) == nil
	if !protected && !allowUnprotected {
		return nil, ErrNeedsConsent
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, certDER, err := generate()
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(filepath.Join(dir, certFile), certPEM, 0o644); err != nil {
		return nil, err
	}
	if protected {
		blob, err := seal(wrap, keyDER, []byte(Fingerprint(certDER)))
		if err != nil {
			return nil, err
		}
		if err := writeAtomic(filepath.Join(dir, encFile), blob); err != nil {
			return nil, err
		}
	} else if err := writeAtomic(filepath.Join(dir, plainFile), keyPEM(keyDER)); err != nil {
		return nil, err
	}
	return Load(dir, ks, allowUnprotected)
}

func loadProtected(dir string, ks KeyStore) (*Identity, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, certFile))
	if err != nil {
		return nil, fmt.Errorf("load identity: %w", err)
	}
	certDER, err := certDERFromPEM(certPEM)
	if err != nil {
		return nil, err
	}
	blob, err := os.ReadFile(filepath.Join(dir, encFile))
	if err != nil {
		return nil, err
	}
	wrap, err := ks.Get()
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, ErrKeyLost
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrKeyStoreUnavailable, err)
	}
	keyDER, err := open(wrap, blob, []byte(Fingerprint(certDER)))
	if err != nil {
		return nil, fmt.Errorf("decrypt identity key: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM(keyDER))
	if err != nil {
		return nil, fmt.Errorf("load identity: %w", err)
	}
	return &Identity{Certificate: cert, Fingerprint: Fingerprint(certDER), Protection: ProtectedByKeychain}, nil
}

func loadUnprotected(dir string, ks KeyStore) (*Identity, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, certFile))
	if err != nil {
		return nil, fmt.Errorf("load identity: %w", err)
	}
	keyP, err := os.ReadFile(filepath.Join(dir, plainFile))
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyP)
	if err != nil {
		return nil, fmt.Errorf("load identity: %w", err)
	}
	id := &Identity{Certificate: cert, Fingerprint: Fingerprint(cert.Certificate[0]), Protection: Unprotected}

	// Opportunistic migration: if a keychain is usable now, upgrade.
	block, _ := pem.Decode(keyP)
	if block == nil {
		return id, nil
	}
	wrap := make([]byte, 32)
	if _, err := rand.Read(wrap); err != nil || ks.Set(wrap) != nil {
		return id, nil
	}
	blob, err := seal(wrap, block.Bytes, []byte(id.Fingerprint))
	if err == nil {
		err = writeAtomic(filepath.Join(dir, encFile), blob)
	}
	if err == nil {
		// Verify the new copy before the plain one is removed.
		if migrated, err := loadProtected(dir, ks); err == nil && migrated.Fingerprint == id.Fingerprint {
			_ = os.Remove(filepath.Join(dir, plainFile))
			return migrated, nil
		}
	}
	_ = os.Remove(filepath.Join(dir, encFile)) // roll back; keep the working plain key
	return id, nil
}

func generate() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "klick-device"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(100, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return key, der, err
}

func keyPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func certDERFromPEM(p []byte) ([]byte, error) {
	b, _ := pem.Decode(p)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("invalid certificate file")
	}
	return b.Bytes, nil
}

// seal encrypts plaintext with AES-256-GCM. aad binds the ciphertext to the
// certificate so a key file cannot be paired with a different certificate.
func seal(wrap, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(wrap)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(append([]byte{}, encMagic...), nonce...)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

func open(wrap, blob, aad []byte) ([]byte, error) {
	gcm, err := newGCM(wrap)
	if err != nil {
		return nil, err
	}
	n := len(encMagic) + gcm.NonceSize()
	if len(blob) < n+gcm.Overhead() || !bytes.Equal(blob[:len(encMagic)], encMagic) {
		return nil, errors.New("invalid key file")
	}
	return gcm.Open(nil, blob[len(encMagic):n], blob[n:], aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid wrapping key")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
