package transfer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/your-user/klick/internal/identity"
)

// IncomingRequest is presented to the receiving user for a decision.
type IncomingRequest struct {
	ID              string // identifies this request in the UI
	PeerFingerprint string // authenticated by the TLS handshake
	PeerAddr        string
	SenderName      string // self-asserted by the sender, treat as untrusted
	SenderOS        string
	Files           []FileEntry
	TotalSize       int64
	SAS             string // compare with the sender's screen
}

// Decision is the user's answer.
type Decision struct {
	Accept bool
	Dir    string // destination directory when accepted
}

// Hooks connect the server to the UI.
type Hooks struct {
	// OnRequest blocks until the user decides. It must return promptly when
	// ctx is cancelled (sender gone or timeout).
	OnRequest  func(ctx context.Context, req IncomingRequest) Decision
	OnProgress func(Progress)
	// OnFinished is called exactly once per accepted session; err is nil on
	// success.
	OnFinished func(sessionID string, err error)
}

type fileState uint8

const (
	statePending fileState = iota
	stateInflight
	stateDone
)

type session struct {
	id        string
	peerFP    string
	files     []FileEntry
	targets   []string
	state     []fileState
	remaining int
	total     int64
	received  atomic.Int64
	lastSeen  time.Time
}

// Server receives files.
type Server struct {
	hooks Hooks
	tls   *identity.Identity
	srv   *http.Server

	mu       sync.Mutex
	sessions map[string]*session // by token
	pending  map[string]bool     // peer fingerprints with an open request
	done     chan struct{}
	once     sync.Once
}

// NewServer creates a receiving server.
func NewServer(id *identity.Identity, hooks Hooks) *Server {
	s := &Server{hooks: hooks, tls: id, sessions: map[string]*session{}, pending: map[string]bool{}, done: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/request", s.handleRequest)
	mux.HandleFunc("PUT /v1/upload/{token}/{index}", s.handleUpload)
	mux.HandleFunc("DELETE /v1/session/{token}", s.handleCancel)
	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // handshake noise from port scanners
	}
	return s
}

// Serve accepts connections on ln (plain TCP; TLS is added here).
func (s *Server) Serve(ln net.Listener) error {
	go s.janitor()
	err := s.srv.Serve(tlsListener(ln, identity.ServerTLSConfig(s.tls)))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.once.Do(func() { close(s.done) })
	return s.srv.Shutdown(ctx)
}

func (s *Server) janitor() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			var expired []string
			s.mu.Lock()
			for tok, sess := range s.sessions {
				if time.Since(sess.lastSeen) > sessionTTL {
					expired = append(expired, sess.id)
					delete(s.sessions, tok)
				}
			}
			s.mu.Unlock()
			for _, id := range expired {
				s.finished(id, ErrTimeout)
			}
		}
	}
}

func (s *Server) finished(id string, err error) {
	if s.hooks.OnFinished != nil {
		s.hooks.OnFinished(id, err)
	}
}

func (s *Server) handleRequest(w http.ResponseWriter, r *http.Request) {
	fp, err := identity.PeerFingerprint(r.TLS)
	if err != nil {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBody)
	var req Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	files, total, err := SanitizeEntries(req.Files)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sas, err := identity.SAS(r.TLS)
	if err != nil {
		http.Error(w, "TLS 1.3 required", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	if s.pending[fp] || len(s.pending) >= 8 {
		s.mu.Unlock()
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	s.pending[fp] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, fp)
		s.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(r.Context(), RequestTimeout)
	defer cancel()
	id := randHex(8)
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	dec := s.hooks.OnRequest(ctx, IncomingRequest{
		ID: id, PeerFingerprint: fp, PeerAddr: host,
		SenderName: CleanLabel(req.SenderName, 64), SenderOS: CleanLabel(req.SenderOS, 16),
		Files: files, TotalSize: total, SAS: sas,
	})
	if !dec.Accept || ctx.Err() != nil {
		writeJSON(w, http.StatusForbidden, Response{})
		return
	}
	dir, err := filepath.Abs(dec.Dir)
	if err == nil {
		var fi os.FileInfo
		if fi, err = os.Stat(dir); err == nil && !fi.IsDir() {
			err = errors.New("not a directory")
		}
	}
	if err != nil {
		http.Error(w, "invalid destination", http.StatusInternalServerError)
		s.finished(id, fmt.Errorf("invalid destination: %w", err))
		return
	}
	targets := planTargets(dir, files)
	sess := &session{id: id, peerFP: fp, files: files, targets: targets,
		state: make([]fileState, len(files)), remaining: len(files), total: total, lastSeen: time.Now()}
	token := randHex(32)
	s.mu.Lock()
	s.sessions[token] = sess
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, Response{Accepted: true, Token: token})
}

// planTargets maps relative paths to absolute destinations. The top-level
// name of every item is made unique so that existing files are never
// overwritten ("photo.jpg" becomes "photo (1).jpg").
func planTargets(dir string, files []FileEntry) []string {
	tops := map[string]string{}
	out := make([]string, len(files))
	for i, f := range files {
		top, rest, isDir := strings.Cut(f.Path, "/")
		mapped, ok := tops[top]
		if !ok {
			mapped = uniqueName(dir, top, !isDir)
			tops[top] = mapped
		}
		p := mapped
		if isDir {
			p += "/" + rest
		}
		out[i] = filepath.Join(dir, filepath.FromSlash(p))
	}
	return out
}

func uniqueName(dir, name string, isFile bool) string {
	exists := func(n string) bool {
		_, err := os.Lstat(filepath.Join(dir, n))
		return err == nil
	}
	if !exists(name) {
		return name
	}
	ext := ""
	if isFile {
		ext = path.Ext(name)
	}
	base := strings.TrimSuffix(name, ext)
	for n := 1; ; n++ {
		cand := fmt.Sprintf("%s (%d)%s", base, n, ext)
		if !exists(cand) {
			return cand
		}
	}
}

func (s *Server) lookup(token, fp string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[token]
	// The token alone is not enough: it is bound to the authenticated peer.
	if sess == nil || subtle.ConstantTimeCompare([]byte(sess.peerFP), []byte(fp)) != 1 {
		return nil
	}
	sess.lastSeen = time.Now()
	return sess
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	fp, err := identity.PeerFingerprint(r.TLS)
	if err != nil {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	token := r.PathValue("token")
	sess := s.lookup(token, fp)
	idx, convErr := strconv.Atoi(r.PathValue("index"))
	if sess == nil || convErr != nil || idx < 0 || idx >= len(sess.files) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.mu.Lock()
	if sess.state[idx] != statePending {
		s.mu.Unlock()
		http.Error(w, "already received", http.StatusConflict)
		return
	}
	sess.state[idx] = stateInflight
	s.mu.Unlock()

	ok := false
	defer func() {
		if !ok {
			s.mu.Lock()
			sess.state[idx] = statePending
			s.mu.Unlock()
		}
	}()

	entry, target := sess.files[idx], sess.targets[idx]
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		http.Error(w, "cannot create directory", http.StatusInternalServerError)
		return
	}
	part := target + ".klickpart"
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		http.Error(w, "cannot create file", http.StatusInternalServerError)
		return
	}
	fail := func(code int, msg string) {
		_ = f.Close()
		_ = os.Remove(part)
		http.Error(w, msg, code)
	}

	h := sha256.New()
	rep := &reporter{fn: s.hooks.OnProgress}
	prog := func(force bool) {
		rep.report(Progress{SessionID: sess.id, FileIndex: idx, FileCount: len(sess.files),
			FileName: entry.Path, BytesDone: sess.received.Load(), BytesTotal: sess.total}, force)
	}
	body := &idleReader{r: r.Body, rc: http.NewResponseController(w)}
	n, err := io.Copy(io.MultiWriter(f, h, writerFunc(func(p []byte) {
		sess.received.Add(int64(len(p)))
		prog(false)
	})), io.LimitReader(body, entry.Size+1))
	if err != nil {
		fail(http.StatusBadRequest, "upload interrupted")
		return
	}
	if n != entry.Size {
		fail(http.StatusBadRequest, "size mismatch")
		return
	}
	// Trailers are only available after the body was read to EOF.
	want, _ := hex.DecodeString(r.Trailer.Get(HeaderSHA))
	if subtle.ConstantTimeCompare(want, h.Sum(nil)) != 1 {
		fail(http.StatusUnprocessableEntity, "checksum mismatch")
		return
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(part)
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	if err := os.Rename(part, target); err != nil {
		_ = os.Remove(part)
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	prog(true)
	ok = true

	s.mu.Lock()
	sess.state[idx] = stateDone
	sess.remaining--
	complete := sess.remaining == 0
	if complete {
		delete(s.sessions, token)
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
	if complete {
		s.finished(sess.id, nil)
	}
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	fp, err := identity.PeerFingerprint(r.TLS)
	if err != nil {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	token := r.PathValue("token")
	sess := s.lookup(token, fp)
	if sess == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
	s.finished(sess.id, ErrCancelled)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

// idleReader aborts uploads that stall for longer than idleTimeout while
// allowing arbitrarily long transfers that keep making progress.
type idleReader struct {
	r  io.Reader
	rc *http.ResponseController
}

func (i *idleReader) Read(p []byte) (int, error) {
	_ = i.rc.SetReadDeadline(time.Now().Add(idleTimeout))
	return i.r.Read(p)
}
