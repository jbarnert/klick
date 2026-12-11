package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/your-user/klick/internal/identity"
)

// Target is the receiving device. Fingerprint is pinned: the connection fails
// unless the peer proves possession of exactly that certificate.
type Target struct {
	Addr        string
	Port        int
	Fingerprint string
}

// SendHooks receive status updates while sending. All are optional.
type SendHooks struct {
	// OnSAS is called right after the secure channel is established, while
	// the receiver is still deciding. Show it so both users can compare.
	OnSAS      func(sas string)
	OnAccepted func()
	OnProgress func(Progress)
}

// Client sends files.
type Client struct {
	id     *identity.Identity
	name   string
	osName string
}

// NewClient creates a sending client.
func NewClient(id *identity.Identity, deviceName, osName string) *Client {
	return &Client{id: id, name: deviceName, osName: osName}
}

// Send transfers files to the target. It returns ErrDeclined if the receiving
// user declines.
func (c *Client) Send(ctx context.Context, t Target, files []LocalFile, h SendHooks) error {
	tlsCfg := identity.ClientTLSConfig(c.id, t.Fingerprint)
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: tlsCfg}
			conn, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if h.OnSAS != nil {
				cs := conn.(*tls.Conn).ConnectionState()
				if sas, err := identity.SAS(&cs); err == nil {
					h.OnSAS(sas)
				}
			}
			return conn, nil
		},
		MaxIdleConns:    1,
		IdleConnTimeout: time.Minute,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr}
	base := "https://" + net.JoinHostPort(t.Addr, strconv.Itoa(t.Port))

	entries := make([]FileEntry, len(files))
	var total int64
	for i, f := range files {
		entries[i] = FileEntry{Path: f.RelPath, Size: f.Size}
		total += f.Size
	}
	body, _ := json.Marshal(Request{SenderName: c.name, SenderOS: c.osName, Files: entries})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/request", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	var rsp Response
	switch resp.StatusCode {
	case http.StatusOK:
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&rsp)
	case http.StatusForbidden:
		err = ErrDeclined
	case http.StatusTooManyRequests:
		err = ErrBusy
	default:
		err = fmt.Errorf("receiver answered %s", resp.Status)
	}
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if !rsp.Accepted || rsp.Token == "" {
		return ErrDeclined
	}
	if h.OnAccepted != nil {
		h.OnAccepted()
	}

	rep := &reporter{fn: h.OnProgress}
	var sent int64
	for i, f := range files {
		if err := c.upload(ctx, hc, base, rsp.Token, i, f, len(files), total, &sent, rep); err != nil {
			if ctx.Err() != nil {
				c.cancel(hc, base, rsp.Token)
				return ErrCancelled
			}
			return fmt.Errorf("%s: %w", f.RelPath, err)
		}
	}
	return nil
}

func (c *Client) cancel(hc *http.Client, base, token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, base+"/v1/session/"+token, nil)
	if resp, err := hc.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

func (c *Client) upload(ctx context.Context, hc *http.Client, base, token string, idx int, f LocalFile,
	count int, total int64, sent *int64, rep *reporter) error {
	file, err := os.Open(f.AbsPath)
	if err != nil {
		return err
	}
	defer file.Close()

	body := &hashingReader{r: io.LimitReader(file, f.Size), h: sha256.New()}
	body.onRead = func(n int) {
		*sent += int64(n)
		rep.report(Progress{FileIndex: idx, FileCount: count, FileName: f.RelPath, BytesDone: *sent, BytesTotal: total}, false)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, base+"/v1/upload/"+token+"/"+strconv.Itoa(idx), body)
	req.ContentLength = -1 // chunked, so the checksum can follow as a trailer
	req.Trailer = http.Header{HeaderSHA: nil}
	body.trailer = req.Trailer

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("receiver answered %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	rep.report(Progress{FileIndex: idx, FileCount: count, FileName: f.RelPath, BytesDone: *sent, BytesTotal: total}, true)
	return nil
}

// hashingReader hashes everything read and publishes the digest as an HTTP
// trailer when the body ends.
type hashingReader struct {
	r io.Reader
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
	trailer http.Header
	onRead  func(int)
}

func (r *hashingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.h.Write(p[:n])
		if r.onRead != nil {
			r.onRead(n)
		}
	}
	if err == io.EOF && r.trailer != nil {
		r.trailer.Set(HeaderSHA, hex.EncodeToString(r.h.Sum(nil)))
	}
	return n, err
}
