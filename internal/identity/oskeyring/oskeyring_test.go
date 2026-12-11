package oskeyring

import (
	"errors"
	"testing"

	"github.com/your-user/klick/internal/identity"
)

// With no usable keychain (typical for CI and headless Linux), the real
// adapter must report "unavailable" - not "not found" and not a panic - so
// that identity.Load asks the user instead of treating the key as lost.
func TestNoKeychainIsReportedAsUnavailable(t *testing.T) {
	s := Store{}
	if err := s.Set([]byte("probe-probe-probe-probe-probe-12")); err == nil {
		_ = s.Delete()
		t.Skip("a working keychain is present; fallback path not testable here")
	}
	if _, err := s.Get(); err == nil || errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Get on unavailable keychain returned %v", err)
	}
	if _, err := identity.Load(t.TempDir(), s, false); !errors.Is(err, identity.ErrNeedsConsent) {
		t.Fatalf("want ErrNeedsConsent, got %v", err)
	}
	if id, err := identity.Load(t.TempDir(), s, true); err != nil || id.Protection != identity.Unprotected {
		t.Fatalf("consented fallback failed: %v", err)
	}
}
