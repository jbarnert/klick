package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	wr "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/your-user/klick/internal/discovery"
	"github.com/your-user/klick/internal/identity"
	"github.com/your-user/klick/internal/identity/oskeyring"
	"github.com/your-user/klick/internal/transfer"
)

// App is the Wails-bound application object. All exported methods are
// callable from the frontend; events are pushed to it with wr.EventsEmit.
type App struct {
	ctx    context.Context
	cancel context.CancelFunc

	cfgDir string
	cfg    settings
	id     *identity.Identity
	disc   *discovery.Service
	srv    *transfer.Server
	client *transfer.Client

	mu         sync.Mutex
	pending    map[string]chan transfer.Decision // incoming requests awaiting the user
	sending    map[string]context.CancelFunc
	ks         identity.KeyStore
	startState string // ok | needsConsent | keyStoreUnavailable | keyLost | error
	startMsg   string
}

func NewApp() *App {
	return &App{ks: oskeyring.Store{}, pending: map[string]chan transfer.Decision{}, sending: map[string]context.CancelFunc{}}
}

// ---- DTOs sent to the frontend ------------------------------------------------

type SelfInfo struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Short       string `json:"short"`
	DownloadDir string `json:"downloadDir"`
	Protection  string `json:"protection"` // keychain | unprotected
}

// StartupInfo describes whether the app is ready or needs a user decision.
type StartupInfo struct {
	State   string `json:"state"`
	Message string `json:"message"`
	KeyFile string `json:"keyFile"`
}

type PeerDTO struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	OS    string `json:"os"`
	Addr  string `json:"addr"`
	Short string `json:"short"`
}

type PathInfo struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	IsDir bool   `json:"isDir"`
	Files int    `json:"files"`
	Size  int64  `json:"size"`
}

type IncomingDTO struct {
	ID          string `json:"id"`
	SenderName  string `json:"senderName"`
	SenderOS    string `json:"senderOS"`
	Known       bool   `json:"known"` // seen via discovery with the same fingerprint
	Short       string `json:"short"`
	FileCount   int    `json:"fileCount"`
	TotalSize   int64  `json:"totalSize"`
	SAS         string `json:"sas"`
	DefaultDir  string `json:"defaultDir"`
	TimeoutSecs int    `json:"timeoutSecs"`
}

type TransferDTO struct {
	ID        string `json:"id"`
	Direction string `json:"direction"` // "send" | "receive"
	State     string `json:"state"`     // waiting | transferring | done | declined | failed | cancelled
	Peer      string `json:"peer"`
	SAS       string `json:"sas,omitempty"`
	File      string `json:"file,omitempty"`
	Done      int64  `json:"done"`
	Total     int64  `json:"total"`
	Error     string `json:"error,omitempty"`
}

// ---- lifecycle ----------------------------------------------------------------

func (a *App) startup(ctx context.Context) {
	a.ctx, a.cancel = context.WithCancel(ctx)
	dir, err := configDir()
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		a.setStartup("error", err.Error())
		return
	}
	a.cfgDir = dir
	a.cfg = loadSettings(dir)
	a.boot(false)
}

// boot loads the identity and starts the services. If the identity cannot be
// loaded without a user decision, it records why and waits for the UI.
func (a *App) boot(allowUnprotected bool) {
	if a.id != nil {
		return
	}
	id, err := identity.Load(a.cfgDir, a.ks, allowUnprotected)
	switch {
	case err == nil:
	case errors.Is(err, identity.ErrNeedsConsent):
		a.setStartup("needsConsent", "")
		return
	case errors.Is(err, identity.ErrKeyStoreUnavailable):
		a.setStartup("keyStoreUnavailable", err.Error())
		return
	case errors.Is(err, identity.ErrKeyLost):
		a.setStartup("keyLost", "")
		return
	default:
		a.setStartup("error", err.Error())
		return
	}
	a.id = id
	if err := a.startServices(); err != nil {
		a.id = nil
		a.setStartup("error", err.Error())
		return
	}
	a.setStartup("ok", "")
}

func (a *App) setStartup(state, msg string) {
	a.mu.Lock()
	a.startState, a.startMsg = state, msg
	a.mu.Unlock()
	wr.EventsEmit(a.ctx, "startup", a.GetStartup())
}

func (a *App) startServices() error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", discovery.DefaultPort))
	if err != nil {
		if ln, err = net.Listen("tcp", ":0"); err != nil {
			return err
		}
	}
	port := ln.Addr().(*net.TCPAddr).Port

	a.srv = transfer.NewServer(a.id, transfer.Hooks{
		OnRequest:  a.onRequest,
		OnProgress: func(p transfer.Progress) { a.emitProgress("receive", p) },
		OnFinished: a.onFinished,
	})
	go func() {
		if err := a.srv.Serve(ln); err != nil {
			wr.EventsEmit(a.ctx, "fatal", err.Error())
		}
	}()

	a.client = transfer.NewClient(a.id, a.cfg.DeviceName, runtime.GOOS)
	a.disc = discovery.New(discovery.Self{ID: a.id.Fingerprint, Name: a.cfg.DeviceName, OS: runtime.GOOS, TCPPort: port},
		discovery.DefaultPort, func() { wr.EventsEmit(a.ctx, "peers", a.GetPeers()) })
	go func() {
		if err := a.disc.Run(a.ctx); err != nil {
			wr.EventsEmit(a.ctx, "fatal", "device discovery failed: "+err.Error())
		}
	}()
	return nil
}

func (a *App) shutdown(_ context.Context) {
	if a.cancel != nil {
		a.cancel()
	}
	if a.srv != nil {
		ctx, c := context.WithTimeout(context.Background(), 2*time.Second)
		defer c()
		_ = a.srv.Shutdown(ctx)
	}
	time.Sleep(100 * time.Millisecond) // let the "bye" broadcast go out
}

// ---- methods called from the frontend ------------------------------------------

func (a *App) GetSelf() SelfInfo {
	if a.id == nil {
		return SelfInfo{}
	}
	return SelfInfo{Name: a.cfg.DeviceName, Fingerprint: a.id.Fingerprint, Short: identity.Short(a.id.Fingerprint),
		DownloadDir: a.cfg.DownloadDir, Protection: string(a.id.Protection)}
}

// GetStartup tells the UI whether it must ask the user something first.
func (a *App) GetStartup() StartupInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	return StartupInfo{State: a.startState, Message: a.startMsg, KeyFile: filepath.Join(a.cfgDir, "identity-key.pem")}
}

// ResolveKeyStorage answers the "no secure key storage" question. With
// allowUnprotected the key is stored as a plain, permission-restricted file;
// otherwise the app quits without having written anything.
func (a *App) ResolveKeyStorage(allowUnprotected bool) {
	if !allowUnprotected {
		wr.Quit(a.ctx)
		return
	}
	a.boot(true)
}

// RetryStartup tries again, e.g. after the user unlocked the keychain.
func (a *App) RetryStartup() { a.boot(false) }

// ResetIdentity deletes the device identity and creates a new one. Other
// devices will see this device as a new, different device.
func (a *App) ResetIdentity() {
	if a.id != nil {
		return
	}
	if err := identity.Reset(a.cfgDir, a.ks); err != nil {
		a.setStartup("error", err.Error())
		return
	}
	a.boot(false)
}

// Quit closes the application.
func (a *App) Quit() { wr.Quit(a.ctx) }

func (a *App) GetPeers() []PeerDTO {
	out := []PeerDTO{}
	if a.disc == nil {
		return out
	}
	for _, p := range a.disc.Peers() {
		out = append(out, PeerDTO{ID: p.ID, Name: p.Name, OS: p.OS, Addr: p.Addr, Short: identity.Short(p.ID)})
	}
	return out
}

// PickFiles opens a native multi-file dialog and describes the selection.
func (a *App) PickFiles() []PathInfo {
	paths, err := wr.OpenMultipleFilesDialog(a.ctx, wr.OpenDialogOptions{Title: "Select files"})
	if err != nil || len(paths) == 0 {
		return []PathInfo{}
	}
	return a.DescribePaths(paths)
}

// PickFolder opens a native folder dialog and describes the selection.
func (a *App) PickFolder() []PathInfo {
	p, err := wr.OpenDirectoryDialog(a.ctx, wr.OpenDialogOptions{Title: "Select a folder to send"})
	if err != nil || p == "" {
		return []PathInfo{}
	}
	return a.DescribePaths([]string{p})
}

// ChooseDirectory lets the receiving user pick a destination folder.
func (a *App) ChooseDirectory(current string) string {
	p, err := wr.OpenDirectoryDialog(a.ctx, wr.OpenDialogOptions{Title: "Save received files to", DefaultDirectory: current})
	if err != nil || p == "" {
		return current
	}
	return p
}

// DescribePaths returns name, file count and size for each dropped/picked path.
func (a *App) DescribePaths(paths []string) []PathInfo {
	out := []PathInfo{}
	for _, p := range paths {
		files, err := transfer.Scan([]string{p})
		if err != nil {
			continue
		}
		var size int64
		for _, f := range files {
			size += f.Size
		}
		st, _ := os.Stat(p)
		out = append(out, PathInfo{Path: p, Name: filepath.Base(p), IsDir: st != nil && st.IsDir(), Files: len(files), Size: size})
	}
	return out
}

// Send starts a transfer in the background and returns its ID.
func (a *App) Send(peerID string, paths []string) (string, error) {
	peer, ok := a.disc.Lookup(peerID)
	if !ok {
		return "", errors.New("device is no longer available")
	}
	files, err := transfer.Scan(paths)
	if err != nil {
		return "", err
	}
	id := randID()
	ctx, cancel := context.WithCancel(a.ctx)
	a.mu.Lock()
	a.sending[id] = cancel
	a.mu.Unlock()

	go func() {
		defer func() {
			cancel()
			a.mu.Lock()
			delete(a.sending, id)
			a.mu.Unlock()
		}()
		var total int64
		for _, f := range files {
			total += f.Size
		}
		dto := TransferDTO{ID: id, Direction: "send", State: "waiting", Peer: peer.Name, Total: total}
		emit := func() { wr.EventsEmit(a.ctx, "transfer", dto) }
		emit()
		err := a.client.Send(ctx, transfer.Target{Addr: peer.Addr, Port: peer.Port, Fingerprint: peer.ID}, files, transfer.SendHooks{
			OnSAS:      func(s string) { dto.SAS = s; emit() },
			OnAccepted: func() { dto.State = "transferring"; emit() },
			OnProgress: func(p transfer.Progress) { dto.File, dto.Done = p.FileName, p.BytesDone; emit() },
		})
		switch {
		case err == nil:
			dto.State, dto.Done = "done", dto.Total
		case errors.Is(err, transfer.ErrDeclined):
			dto.State = "declined"
		case errors.Is(err, transfer.ErrCancelled):
			dto.State = "cancelled"
		default:
			dto.State, dto.Error = "failed", err.Error()
		}
		emit()
	}()
	return id, nil
}

// CancelTransfer aborts a running send.
func (a *App) CancelTransfer(id string) {
	a.mu.Lock()
	cancel := a.sending[id]
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Respond answers an incoming request (called by the accept/decline dialog).
func (a *App) Respond(id string, accept bool, dir string) {
	a.mu.Lock()
	ch := a.pending[id]
	a.mu.Unlock()
	if ch == nil {
		return
	}
	if accept && dir != a.cfg.DownloadDir {
		a.cfg.DownloadDir = dir
		_ = saveSettings(a.cfgDir, a.cfg)
	}
	select {
	case ch <- transfer.Decision{Accept: accept, Dir: dir}:
	default:
	}
}

// ---- server hooks --------------------------------------------------------------

func (a *App) onRequest(ctx context.Context, req transfer.IncomingRequest) transfer.Decision {
	ch := make(chan transfer.Decision, 1)
	a.mu.Lock()
	a.pending[req.ID] = ch
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.pending, req.ID)
		a.mu.Unlock()
	}()

	name, known := req.SenderName, false
	if p, ok := a.disc.Lookup(req.PeerFingerprint); ok {
		name, known = p.Name, true
	}
	wr.EventsEmit(a.ctx, "incoming", IncomingDTO{
		ID: req.ID, SenderName: name, SenderOS: req.SenderOS, Known: known,
		Short: identity.Short(req.PeerFingerprint), FileCount: len(req.Files), TotalSize: req.TotalSize,
		SAS: req.SAS, DefaultDir: a.cfg.DownloadDir, TimeoutSecs: int(transfer.RequestTimeout.Seconds()),
	})
	select {
	case d := <-ch:
		return d
	case <-ctx.Done():
		wr.EventsEmit(a.ctx, "incoming:cancelled", req.ID)
		return transfer.Decision{}
	}
}

func (a *App) emitProgress(dir string, p transfer.Progress) {
	wr.EventsEmit(a.ctx, "transfer", TransferDTO{ID: p.SessionID, Direction: dir, State: "transferring",
		File: p.FileName, Done: p.BytesDone, Total: p.BytesTotal})
}

func (a *App) onFinished(id string, err error) {
	dto := TransferDTO{ID: id, Direction: "receive", State: "done"}
	if err != nil {
		dto.State = "failed"
		dto.Error = err.Error()
		if errors.Is(err, transfer.ErrCancelled) {
			dto.State, dto.Error = "cancelled", ""
		}
	}
	wr.EventsEmit(a.ctx, "transfer", dto)
}

func randID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
