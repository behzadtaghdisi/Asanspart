package tunserver

import (
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Open makes the TUN interface name and returns it as a link endpoint. The
// interface is down until the caller brings it up, and goes away when
// closeDev is called or this process ends.
func Open(name string, ended func(error)) (ep stack.LinkEndpoint, closeDev func(), err error) {
	// Close-on-exec: OpenVPN, Psiphon and sing-box are started by this
	// process, and an interface they inherit stays busy after it is closed
	// here.
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	fail := func(what string, err error) (stack.LinkEndpoint, func(), error) {
		unix.Close(fd) //nolint:errcheck
		return nil, nil, fmt.Errorf("%s %s: %w", what, name, err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return fail("interface", err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		return fail("make interface", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return fail("interface", err)
	}
	link, err := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: MTU, RXChecksumOffload: true,
		ClosedFunc: func(terr tcpip.Error) {
			if terr != nil && ended != nil {
				ended(fmt.Errorf("interface %s: %s", name, terr))
			}
		}})
	if err != nil {
		return fail("interface", err)
	}
	return link, func() { unix.Close(fd) }, nil //nolint:errcheck
}
