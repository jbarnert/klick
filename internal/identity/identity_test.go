package identity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestShort(t *testing.T) {
	if got := Short("abcdef0123456789"); got != "ABCD-EF01" {
		t.Fatalf("Short = %q", got)
	}
}

func TestNewIdentityIsProtectedAndStable(t *testing.T) {
	dir, ks := t.TempDir(), NewMemoryKeyStore()
	a, err := Load(dir, ks, false)
	if err != nil {
		t.Fatal(err)
	}
	if a.Protection != ProtectedByKeychain || exists(filepath.Join(dir, plainFile)) || !exists(filepath.Join(dir, encFile)) {
		t.Fatalf("expected keychain protection, got %s", a.Protection)
	}
	keyDER, _ := os.ReadFile(filepath.Join(dir, encFile))
	if bytes.Contains(keyDER, []byte("PRIVATE KEY")) {
		t.Fatal("key file looks like plaintext")
	}
	b, err := Load(dir, ks, false)
	if err != nil || a.Fingerprint != b.Fingerprint || len(a.Fingerprint) != 64 {
		t.Fatalf("identity not stable: %v", err)
	}
}

func TestNoKeychainNeedsConsent(t *testing.T) {
	dir, ks := t.TempDir(), NewMemoryKeyStore()
	ks.Unavailable = true
	if _, err := Load(dir, ks, false); !errors.Is(err, ErrNeedsConsent) {
		t.Fatalf("want ErrNeedsConsent, got %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files were written without consent: %v", entries)
	}
	id, err := Load(dir, ks, true)
	if err != nil || id.Protection != Unprotected {
		t.Fatalf("consented load failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, plainFile)); fi.Mode().Perm() != 0o600 {
			t.Fatalf("plain key mode %v", fi.Mode().Perm())
		}
	}
	// Still works on the next start without asking again.
	if again, err := Load(dir, ks, false); err != nil || again.Fingerprint != id.Fingerprint {
		t.Fatalf("reload of unprotected identity: %v", err)
	}
}

func TestMigrationWhenKeychainAppears(t *testing.T) {
	dir, ks := t.TempDir(), NewMemoryKeyStore()
	ks.Unavailable = true
	old, err := Load(dir, ks, true)
	if err != nil {
		t.Fatal(err)
	}
	ks.Unavailable = false
	id, err := Load(dir, ks, false)
	if err != nil {
		t.Fatal(err)
	}
	if id.Protection != ProtectedByKeychain || id.Fingerprint != old.Fingerprint {
		t.Fatalf("migration changed identity or failed: %s", id.Protection)
	}
	if exists(filepath.Join(dir, plainFile)) {
		t.Fatal("plain key still on disk after migration")
	}
}

func TestEncryptedIdentityFailureModes(t *testing.T) {
	dir, ks := t.TempDir(), NewMemoryKeyStore()
	if _, err := Load(dir, ks, false); err != nil {
		t.Fatal(err)
	}
	ks.Unavailable = true
	if _, err := Load(dir, ks, true); !errors.Is(err, ErrKeyStoreUnavailable) {
		t.Fatalf("want ErrKeyStoreUnavailable, got %v", err)
	}
	ks.Unavailable = false
	ks.Delete()
	if _, err := Load(dir, ks, true); !errors.Is(err, ErrKeyLost) {
		t.Fatalf("want ErrKeyLost, got %v", err)
	}

	// Tampering with the ciphertext is detected.
	dir2, ks2 := t.TempDir(), NewMemoryKeyStore()
	Load(dir2, ks2, false)
	p := filepath.Join(dir2, encFile)
	b, _ := os.ReadFile(p)
	b[len(b)-1] ^= 1
	os.WriteFile(p, b, 0o600)
	if _, err := Load(dir2, ks2, false); err == nil {
		t.Fatal("tampered key file accepted")
	}

	// A key file cannot be paired with a different certificate.
	dirA, ksA := t.TempDir(), NewMemoryKeyStore()
	dirB, ksB := t.TempDir(), NewMemoryKeyStore()
	Load(dirA, ksA, false)
	Load(dirB, ksB, false)
	certB, _ := os.ReadFile(filepath.Join(dirB, certFile))
	os.WriteFile(filepath.Join(dirA, certFile), certB, 0o644)
	if _, err := Load(dirA, ksA, false); err == nil {
		t.Fatal("key accepted with a swapped certificate")
	}
}

func TestReset(t *testing.T) {
	dir, ks := t.TempDir(), NewMemoryKeyStore()
	a, _ := Load(dir, ks, false)
	if err := Reset(dir, ks); err != nil {
		t.Fatal(err)
	}
	b, err := Load(dir, ks, false)
	if err != nil || a.Fingerprint == b.Fingerprint {
		t.Fatalf("reset did not produce a new identity: %v", err)
	}
}
