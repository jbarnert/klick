package identity

import (
	"errors"
	"sync"
)

// KeyStore holds one small secret (the key-wrapping key) outside the config
// directory, normally in the operating system's keychain.
type KeyStore interface {
	// Get returns ErrNotFound if no secret is stored. Any other error means
	// the store itself cannot be reached (not running, locked, denied).
	Get() ([]byte, error)
	Set(secret []byte) error
	Delete() error
}

// ErrNotFound is returned by KeyStore.Get when the store works but is empty.
var ErrNotFound = errors.New("secret not found")

// MemoryKeyStore is an in-memory KeyStore for tests.
type MemoryKeyStore struct {
	mu          sync.Mutex
	secret      []byte
	Unavailable bool // simulate a missing or locked keychain
}

func NewMemoryKeyStore() *MemoryKeyStore { return &MemoryKeyStore{} }

func (m *MemoryKeyStore) Get() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Unavailable {
		return nil, errors.New("keychain unavailable")
	}
	if m.secret == nil {
		return nil, ErrNotFound
	}
	return append([]byte(nil), m.secret...), nil
}

func (m *MemoryKeyStore) Set(b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Unavailable {
		return errors.New("keychain unavailable")
	}
	m.secret = append([]byte(nil), b...)
	return nil
}

func (m *MemoryKeyStore) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secret = nil
	return nil
}
