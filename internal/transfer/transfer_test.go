package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/your-user/klick/internal/identity"
)

type env struct {
	srvID, cliID *identity.Identity
	port         int
	dir          string
	accept       bool
	sas          chan string
	finished     chan error
	srv          *Server
}

func setup(t *testing.T) *env {
	t.Helper()
	e := &env{dir: t.TempDir(), accept: true, sas: make(chan string, 4), finished: make(chan error, 4)}
	var err error
	if e.srvID, err = identity.Load(t.TempDir(), identity.NewMemoryKeyStore(), false); err != nil {
		t.Fatal(err)
	}
	if e.cliID, err = identity.Load(t.TempDir(), identity.NewMemoryKeyStore(), false); err != nil {
		t.Fatal(err)
	}
	e.srv = NewServer(e.srvID, Hooks{
		OnRequest: func(_ context.Context, r IncomingRequest) Decision {
			e.sas <- r.SAS
			if r.PeerFingerprint != e.cliID.Fingerprint {
				t.Error("server saw wrong peer fingerprint")
			}
			return Decision{Accept: e.accept, Dir: e.dir}
		},
		OnFinished: func(_ string, err error) { e.finished <- err },
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.port = ln.Addr().(*net.TCPAddr).Port
	go e.srv.Serve(ln)
	t.Cleanup(func() { e.srv.Shutdown(context.Background()) })
	return e
}

func (e *env) target(fp string) Target {
	return Target{Addr: "127.0.0.1", Port: e.port, Fingerprint: fp}
}

func write(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRoundTrip(t *testing.T) {
	e := setup(t)
	src := t.TempDir()
	big := make([]byte, 5<<20+123)
	rand.Read(big)
	write(t, filepath.Join(src, "album", "big.bin"), big)
	write(t, filepath.Join(src, "album", "sub", "note.txt"), []byte("hallo"))
	write(t, filepath.Join(src, "album", "empty"), nil)
	write(t, filepath.Join(src, "single.txt"), []byte("single"))
	// Pre-existing file must not be overwritten.
	write(t, filepath.Join(e.dir, "single.txt"), []byte("old"))

	files, err := Scan([]string{filepath.Join(src, "album"), filepath.Join(src, "single.txt")})
	if err != nil || len(files) != 4 {
		t.Fatalf("scan: %v %d", err, len(files))
	}

	var clientSAS string
	var last Progress
	c := NewClient(e.cliID, "tester", "linux")
	err = c.Send(context.Background(), e.target(e.srvID.Fingerprint), files, SendHooks{
		OnSAS:      func(s string) { clientSAS = s },
		OnProgress: func(p Progress) { last = p },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-e.finished; err != nil {
		t.Fatal(err)
	}
	if serverSAS := <-e.sas; serverSAS != clientSAS || len(clientSAS) != 9 {
		t.Fatalf("SAS mismatch: %q vs %q", serverSAS, clientSAS)
	}
	if last.BytesDone != last.BytesTotal || last.BytesTotal != int64(len(big)+5+0+6) {
		t.Fatalf("bad progress %+v", last)
	}
	check := func(rel string, want []byte) {
		got, err := os.ReadFile(filepath.Join(e.dir, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: wrong content (%v)", rel, err)
		}
	}
	check("album/big.bin", big)
	check("album/sub/note.txt", []byte("hallo"))
	check("album/empty", nil)
	check("single (1).txt", []byte("single"))
	check("single.txt", []byte("old"))
	leftovers, _ := filepath.Glob(filepath.Join(e.dir, "*", "*.klickpart"))
	if len(leftovers) > 0 {
		t.Errorf("leftover part files: %v", leftovers)
	}
}

func TestWrongFingerprintRejected(t *testing.T) {
	e := setup(t)
	write(t, filepath.Join(t.TempDir(), "x"), nil)
	src := filepath.Join(t.TempDir(), "f.txt")
	write(t, src, []byte("secret"))
	files, _ := Scan([]string{src})
	c := NewClient(e.cliID, "t", "linux")
	err := c.Send(context.Background(), e.target(strings.Repeat("0", 64)), files, SendHooks{})
	if err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("expected fingerprint error, got %v", err)
	}
	select {
	case <-e.sas:
		t.Fatal("request reached the (impersonated) server")
	default:
	}
}

func TestDeclined(t *testing.T) {
	e := setup(t)
	e.accept = false
	src := filepath.Join(t.TempDir(), "f.txt")
	write(t, src, []byte("x"))
	files, _ := Scan([]string{src})
	err := NewClient(e.cliID, "t", "linux").Send(context.Background(), e.target(e.srvID.Fingerprint), files, SendHooks{})
	if !errors.Is(err, ErrDeclined) {
		t.Fatalf("expected ErrDeclined, got %v", err)
	}
}

func TestTokenBoundToPeer(t *testing.T) {
	e := setup(t)
	other, _ := identity.Load(t.TempDir(), identity.NewMemoryKeyStore(), false)

	hc := func(id *identity.Identity) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: identity.ClientTLSConfig(id, e.srvID.Fingerprint)}}
	}
	url := "https://127.0.0.1:" + strconv.Itoa(e.port)
	resp, err := hc(e.cliID).Post(url+"/v1/request", "application/json",
		strings.NewReader(`{"senderName":"x","files":[{"path":"a.txt","size":1}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	body := buf.String()
	i := strings.Index(body, `"token":"`)
	if i < 0 {
		t.Fatalf("no token in %s", body)
	}
	token := body[i+9 : i+9+64]

	req, _ := http.NewRequest("PUT", url+"/v1/upload/"+token+"/0", strings.NewReader("A"))
	resp, err = hc(other).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("stolen token accepted: %s", resp.Status)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "a.txt")); err == nil {
		t.Fatal("file written by foreign peer")
	}
}

func TestTraversalRejectedByServer(t *testing.T) {
	e := setup(t)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: identity.ClientTLSConfig(e.cliID, e.srvID.Fingerprint)}}
	resp, err := hc.Post("https://127.0.0.1:"+strconv.Itoa(e.port)+"/v1/request", "application/json",
		strings.NewReader(`{"senderName":"x","files":[{"path":"../../evil","size":1}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("traversal not rejected: %s", resp.Status)
	}
	_ = time.Second
}
