//go:build !(linux || darwin || freebsd || windows)

package discovery

import "syscall"

func reuseControl(_, _ string, _ syscall.RawConn) error { return nil }
