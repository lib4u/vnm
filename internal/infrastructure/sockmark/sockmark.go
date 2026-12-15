// Package sockmark marks the agent's own sockets, so the kernel routes and
// classifies them by the mark from their first packet.
package sockmark

import (
	"fmt"
	"syscall"
)

// Control returns a net.Dialer Control function that sets SO_MARK before
// connect. Marking later, in netfilter, would come after the source address
// was chosen.
func Control(mark uint32) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(mark))
		})
		if err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("set SO_MARK %#x: %w", mark, sockErr)
		}
		return nil
	}
}
