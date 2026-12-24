//go:build !linux

package tunserver

import (
	"errors"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Open makes a TUN interface; only Linux nodes have them.
func Open(string, func(error)) (stack.LinkEndpoint, func(), error) {
	return nil, nil, errors.New("TUN interfaces need Linux")
}
