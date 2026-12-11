//go:build darwin || freebsd

package discovery

import "syscall"

// soReusePort is not exported by package syscall on every platform.
const soReusePort = 0x200

// reuseControl lets several instances (and other apps) share the UDP port so
// that every one of them receives broadcasts.
func reuseControl(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		if serr == nil {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
		}
	}); err != nil {
		return err
	}
	return serr
}
