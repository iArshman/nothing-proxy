package sys

import (
	"errors"
	"net"
	"syscall"
	"time"

	"passwall-droid/internal/domain"
)

// DirectDialer returns a net.Dialer tagged with BypassMark so direct WAN requests bypass netfilter loops.
func DirectDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				sockErr = SetSocketMark(fd, domain.BypassMark)
			})
			// Marking needs CAP_NET_ADMIN (root on Android). Without it, dial unmarked
			// instead of failing, e.g. unprivileged environments such as CI.
			if errors.Is(sockErr, syscall.EPERM) || errors.Is(sockErr, syscall.EACCES) {
				return nil
			}
			return sockErr
		},
	}
}
