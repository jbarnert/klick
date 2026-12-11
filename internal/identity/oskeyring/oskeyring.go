// Package oskeyring adapts the operating system keychain (Windows Credential
// Manager, Linux Secret Service via GNOME Keyring / KWallet) to
// identity.KeyStore. It is kept separate so the core stays dependency-free
// and testable without a keychain.
package oskeyring

import (
	"encoding/base64"
	"errors"

	"github.com/zalando/go-keyring"

	"github.com/your-user/klick/internal/identity"
)

const (
	service = "klick"
	account = "identity-wrapping-key"
)

// Store implements identity.KeyStore on top of the OS keychain.
type Store struct{}

var _ identity.KeyStore = Store{}

func (Store) Get() ([]byte, error) {
	s, err := keyring.Get(service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, identity.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(s)
}

func (Store) Set(secret []byte) error {
	return keyring.Set(service, account, base64.StdEncoding.EncodeToString(secret))
}

func (Store) Delete() error {
	if err := keyring.Delete(service, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	return nil
}
