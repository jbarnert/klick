# Klick

Serverless, peer-to-peer, end-to-end encrypted file sharing for your local
network. One small desktop app: it advertises itself, finds other Klick devices,
and sends files **and whole folders** after the receiver accepts.

* No server, no account, no configuration
* Mutual TLS 1.3 with automatically generated device identities ([SECURITY.md](SECURITY.md))
* Windows and Linux (Go + [Wails](https://wails.io))
* Apache-2.0

## Try it without any GUI

The terminal client uses the same core as the desktop app and needs only Go 1.22+:

```sh
go run ./cmd/klick-cli receive --dir ./inbox      # on device B
go run ./cmd/klick-cli list                       # on device A: find devices
go run ./cmd/klick-cli send --to DEVICE-NAME ./folder file.zip
```
Two instances on one machine: give each its own `--config DIR` and `--name`.

## Build the desktop app

Requirements: Go 1.22+, the [Wails v2 CLI](https://wails.io/docs/gettingstarted/installation)
(`go install github.com/wailsapp/wails/v2/cmd/wails@latest`, and make sure
`$(go env GOPATH)/bin` is on your `PATH`). Run `wails doctor` to verify.
Linux additionally needs GTK3 and WebKit2GTK
(`sudo apt install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev`).

```sh
go mod tidy
wails dev                       # Windows: run with live reload
wails dev -tags webkit2_41      # Linux with WebKit2GTK 4.1
wails build                     # binary in build/bin (add -tags webkit2_41 on Linux)
go test -race ./internal/...    # core tests, no GUI needed
```

## Firewall
Allow **UDP 47900** (discovery) and **TCP 47900** (transfers) on private networks.

## Layout
```
internal/identity    device key/cert, keychain-protected storage, TLS configs, SAS
internal/identity/oskeyring  OS keychain adapter
cmd/klick-cli         terminal client
internal/discovery   UDP broadcast advertise + listen, peer registry
internal/transfer    HTTPS server/client, sanitizing, folder scan
app.go, main.go      Wails bindings
frontend/dist        UI (plain HTML/CSS/JS, no build step)
```
