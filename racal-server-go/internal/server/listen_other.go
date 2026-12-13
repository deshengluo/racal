//go:build !unix

package server

import (
	"fmt"
	"net"
	"strconv"
)

// listenTCP 在非 Unix 平台上回退到 net.Listen。这些平台上 backlog 由运行时
// 决定，SO_REUSEADDR 由 Go 管理，无法完全复刻 Java 的监听器选项。
func listenTCP(host string, port, backlog int, reuseAddress bool) (net.Listener, error) {
	_ = backlog
	_ = reuseAddress
	address := net.JoinHostPort(host, strconv.Itoa(port))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", address, err)
	}
	return listener, nil
}
