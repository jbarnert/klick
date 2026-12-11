// Command klick-cli is a terminal client for Klick. It uses exactly the same
// core as the desktop app (discovery, mutual TLS, key protection), so it works
// without Wails and is handy for headless machines and testing.
//
//	klick-cli list                         show devices found in 6 seconds
//	klick-cli receive [--dir D]            wait for transfers, ask before accepting
//	klick-cli send --to NAME|ID PATH...    send files/folders to a device
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/your-user/klick/internal/discovery"
	"github.com/your-user/klick/internal/identity"
	"github.com/your-user/klick/internal/identity/oskeyring"
	"github.com/your-user/klick/internal/transfer"
)

type common struct {
	cfgDir, name   string
	allowUnprotect bool
}

func (c *common) flags(fs *flag.FlagSet) {
	base, _ := os.UserConfigDir()
	host, _ := os.Hostname()
	fs.StringVar(&c.cfgDir, "config", filepath.Join(base, "klick"), "config directory (identity lives here)")
	fs.StringVar(&c.name, "name", host, "device name shown to others")
	fs.BoolVar(&c.allowUnprotect, "allow-unprotected-key", false, "store the key unprotected if no system keychain exists (skips the question)")
}

func (c *common) identity() (*identity.Identity, error) {
	id, err := identity.Load(c.cfgDir, oskeyring.Store{}, c.allowUnprotect)
	if errors.Is(err, identity.ErrNeedsConsent) {
		fmt.Fprintln(os.Stderr, "No system keychain (Windows Credential Manager / Linux Secret Service) was found.")
		fmt.Fprintln(os.Stderr, "The device key can be stored as a plain file readable by anyone with access to your user files.")
		fmt.Fprintln(os.Stderr, "File transfers stay encrypted either way.")
		if !ask("Store the key unprotected? [y/N] ") {
			return nil, errors.New("aborted: no secure key storage")
		}
		return identity.Load(c.cfgDir, oskeyring.Store{}, true)
	}
	if err == nil && id.Protection == identity.Unprotected {
		fmt.Fprintln(os.Stderr, "warning: device key is stored unprotected (no system keychain)")
	}
	return id, err
}

var stdin = bufio.NewReader(os.Stdin)
var stdinMu sync.Mutex

func ask(q string) bool {
	stdinMu.Lock()
	defer stdinMu.Unlock()
	fmt.Print(q)
	line, _ := stdin.ReadString('\n')
	l := strings.ToLower(strings.TrimSpace(line))
	return l == "y" || l == "yes" || l == "j" || l == "ja"
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: klick-cli list | receive | send --to DEVICE PATH...")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var err error
	switch os.Args[1] {
	case "list":
		err = cmdList(ctx, os.Args[2:])
	case "receive":
		err = cmdReceive(ctx, os.Args[2:])
	case "send":
		err = cmdSend(ctx, os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func startDiscovery(ctx context.Context, id *identity.Identity, name string, tcpPort int) *discovery.Service {
	d := discovery.New(discovery.Self{ID: id.Fingerprint, Name: name, OS: runtime.GOOS, TCPPort: tcpPort}, discovery.DefaultPort, nil)
	go func() {
		if err := d.Run(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "discovery failed:", err)
		}
	}()
	return d
}

func cmdList(ctx context.Context, args []string) error {
	var c common
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	c.flags(fs)
	fs.Parse(args)
	id, err := c.identity()
	if err != nil {
		return err
	}
	d := startDiscovery(ctx, id, c.name, 0)
	fmt.Println("searching for 6 seconds…")
	select {
	case <-time.After(6 * time.Second):
	case <-ctx.Done():
	}
	peers := d.Peers()
	if len(peers) == 0 {
		fmt.Println("no devices found")
	}
	for _, p := range peers {
		fmt.Printf("%-24s %-8s %s:%d  %s\n", p.Name, p.OS, p.Addr, p.Port, identity.Short(p.ID))
	}
	return nil
}

func cmdReceive(ctx context.Context, args []string) error {
	var c common
	fs := flag.NewFlagSet("receive", flag.ExitOnError)
	c.flags(fs)
	dir := fs.String("dir", ".", "where to save received files")
	auto := fs.Bool("auto-accept", false, "accept everything WITHOUT asking (testing only)")
	fs.Parse(args)
	id, err := c.identity()
	if err != nil {
		return err
	}
	srv := transfer.NewServer(id, transfer.Hooks{
		OnRequest: func(rctx context.Context, r transfer.IncomingRequest) transfer.Decision {
			fmt.Printf("\n%s (%s, %s) wants to send %d file(s), %.2f MB\n", r.SenderName, r.SenderOS, identity.Short(r.PeerFingerprint), len(r.Files), float64(r.TotalSize)/1e6)
			fmt.Printf("Security code: %s  (must match the sender's screen)\n", r.SAS)
			if *auto || ask("Accept? [y/N] ") {
				return transfer.Decision{Accept: true, Dir: *dir}
			}
			return transfer.Decision{}
		},
		OnFinished: func(_ string, err error) {
			if err != nil {
				fmt.Println("transfer failed:", err)
			} else {
				fmt.Println("transfer complete")
			}
		},
	})
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", discovery.DefaultPort))
	if err != nil {
		if ln, err = net.Listen("tcp", ":0"); err != nil {
			return err
		}
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go srv.Serve(ln)
	startDiscovery(ctx, id, c.name, port)
	fmt.Printf("%s is visible as %q (%s). Saving to %s. Ctrl+C to stop.\n", "klick-cli", c.name, identity.Short(id.Fingerprint), *dir)
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	time.Sleep(150 * time.Millisecond) // let the goodbye broadcast out
	return nil
}

func cmdSend(ctx context.Context, args []string) error {
	var c common
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	c.flags(fs)
	to := fs.String("to", "", "device name or ID prefix (see: klick-cli list)")
	fs.Parse(args)
	if *to == "" || fs.NArg() == 0 {
		return errors.New("usage: klick-cli send --to DEVICE PATH...")
	}
	files, err := transfer.Scan(fs.Args())
	if err != nil {
		return err
	}
	id, err := c.identity()
	if err != nil {
		return err
	}
	d := startDiscovery(ctx, id, c.name, 0)
	fmt.Printf("looking for %q…\n", *to)
	var peer discovery.Peer
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if peer = match(d.Peers(), *to); peer.ID != "" {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if peer.ID == "" {
		return fmt.Errorf("device %q not found", *to)
	}
	var total int64
	for _, f := range files {
		total += f.Size
	}
	fmt.Printf("sending %d file(s), %.2f MB to %s (%s:%d)\n", len(files), float64(total)/1e6, peer.Name, peer.Addr, peer.Port)
	err = transfer.NewClient(id, c.name, runtime.GOOS).Send(ctx, transfer.Target{Addr: peer.Addr, Port: peer.Port, Fingerprint: peer.ID}, files, transfer.SendHooks{
		OnSAS: func(s string) {
			fmt.Printf("security code: %s  (compare with the receiver, waiting for accept…)\n", s)
		},
		OnAccepted: func() { fmt.Println("accepted, transferring…") },
		OnProgress: func(p transfer.Progress) {
			fmt.Printf("\r%5.1f%%  %s\033[K", 100*float64(p.BytesDone)/float64(max(p.BytesTotal, 1)), p.FileName)
		},
	})
	fmt.Println()
	if err == nil {
		fmt.Println("done")
	}
	return err
}

func match(peers []discovery.Peer, q string) discovery.Peer {
	q = strings.ToLower(q)
	for _, p := range peers {
		if strings.ToLower(p.Name) == q || (len(q) >= 4 && strings.HasPrefix(p.ID, q)) {
			return p
		}
	}
	return discovery.Peer{}
}
