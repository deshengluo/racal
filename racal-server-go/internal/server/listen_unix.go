//go:build unix

package server

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

// listenTCP 在 Unix 上直接创建监听 socket，使 server.backlog 和
// server.reuse-address 成为真实的内核选项。Go 的 net.Listen 会强制
// 打开 SO_REUSEADDR 且无法设置 backlog，因此这里不复用它。
func listenTCP(host string, port, backlog int, reuseAddress bool) (net.Listener, error) {
	ip, err := resolveListenIP(host)
	if err != nil {
		return nil, err
	}

	family := syscall.AF_INET
	var sockaddr syscall.Sockaddr
	if v4 := ip.To4(); v4 != nil {
		address := &syscall.SockaddrInet4{Port: port}
		copy(address.Addr[:], v4)
		sockaddr = address
	} else {
		v6 := ip.To16()
		if v6 == nil {
			return nil, fmt.Errorf("unsupported listen address")
		}
		family = syscall.AF_INET6
		address := &syscall.SockaddrInet6{Port: port}
		copy(address.Addr[:], v6)
		sockaddr = address
	}

	syscall.ForkLock.RLock()
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("socket: %w", err)
	}
	release := true
	defer func() {
		if release {
			_ = syscall.Close(fd)
		}
	}()

	reuse := 0
	if reuseAddress {
		reuse = 1
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, reuse); err != nil {
		return nil, fmt.Errorf("setsockopt SO_REUSEADDR: %w", err)
	}
	if err := syscall.Bind(fd, sockaddr); err != nil {
		return nil, fmt.Errorf("bind: %w", err)
	}
	if err := syscall.Listen(fd, backlog); err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	file := os.NewFile(uintptr(fd), "racal-listener")
	release = false
	listener, err := net.FileListener(file)
	_ = file.Close()
	if err != nil {
		return nil, fmt.Errorf("file listener: %w", err)
	}
	return listener, nil
}

func resolveListenIP(host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	addresses, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve listen host: %w", err)
	}
	for _, ip := range addresses {
		if ip.To4() != nil {
			return ip, nil
		}
	}
	if len(addresses) > 0 {
		return addresses[0], nil
	}
	return nil, fmt.Errorf("cannot resolve listen host")
}
