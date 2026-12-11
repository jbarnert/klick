// Package transfer implements the file transfer protocol: an HTTPS (mutual
// TLS 1.3) server that receives files and a client that sends them.
//
// Protocol (all endpoints require mutual TLS):
//
//	POST   /v1/request                 sender announces files; blocks until the
//	                                   receiving user accepts or declines
//	PUT    /v1/upload/{token}/{index}  streams one file; SHA-256 sent as trailer
//	DELETE /v1/session/{token}         cancel
package transfer

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"
)

const (
	MaxFiles       = 50000
	MaxRequestBody = 32 << 20
	// RequestTimeout is how long the receiving user has to respond.
	RequestTimeout = 2 * time.Minute
	idleTimeout    = 30 * time.Second
	sessionTTL     = 15 * time.Minute
	// HeaderSHA is the HTTP trailer carrying the hex SHA-256 of a file body.
	HeaderSHA = "X-Klick-Sha256"
)

var (
	ErrDeclined  = errors.New("the receiver declined the transfer")
	ErrBusy      = errors.New("the receiver is busy, try again later")
	ErrCancelled = errors.New("transfer cancelled")
	ErrTimeout   = errors.New("transfer timed out")
)

// FileEntry describes one file in a transfer. Path uses "/" separators and is
// relative (e.g. "photos/2024/a.jpg").
type FileEntry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// Request is the body of POST /v1/request.
type Request struct {
	SenderName string      `json:"senderName"`
	SenderOS   string      `json:"senderOS"`
	Files      []FileEntry `json:"files"`
}

// Response is the answer to a Request.
type Response struct {
	Accepted bool   `json:"accepted"`
	Token    string `json:"token,omitempty"`
}

// Progress reports transfer progress on either side.
type Progress struct {
	SessionID  string
	FileIndex  int
	FileCount  int
	FileName   string
	BytesDone  int64
	BytesTotal int64
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the OS CSPRNG failing is unrecoverable
	}
	return hex.EncodeToString(b)
}

// CleanLabel removes control characters and bounds the length of strings that
// come from the network before they are shown to the user.
func CleanLabel(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	if s == "" {
		return "Unknown"
	}
	return s
}

// reporter throttles progress callbacks.
type reporter struct {
	fn   func(Progress)
	last time.Time
}

func (r *reporter) report(p Progress, force bool) {
	if r.fn == nil {
		return
	}
	if now := time.Now(); force || now.Sub(r.last) >= 100*time.Millisecond {
		r.last = now
		r.fn(p)
	}
}
