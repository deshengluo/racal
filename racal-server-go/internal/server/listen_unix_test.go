//go:build unix

package server

import (
	"io"
	"net"
	"syscall"
	"testing"

	"racal-server-go/internal/config"
	"racal-server-go/internal/logging"
)

func socketReuseAddress(t *testing.T, listener net.Listener) int {
	t.Helper()
	tcp, ok := listener.(*net.TCPListener)
	if !ok {
		t.Fatalf("unexpected listener type %T", listener)
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var reuse int
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		reuse, optionErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR)
	}); err != nil {
		t.Fatal(err)
	}
	if optionErr != nil {
		t.Fatal(optionErr)
	}
	return reuse
}

func TestUnixListenerAppliesReuseAddress(t *testing.T) {
	for _, reuseAddress := range []bool{true, false} {
		cfg := config.Default()
		cfg.Host = "127.0.0.1"
		cfg.Port = 0
		cfg.ReuseAddress = reuseAddress
		cfg.Backlog = 16
		cfg.MasterKeys = syntheticKeys
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		logger := logging.New("json", false, 2, io.Discard)
		service := New(cfg, newTestDispatcher(t, cfg, logger), logger)
		if err := service.Bind(); err != nil {
			t.Fatal(err)
		}
		wantEnabled := reuseAddress
		if gotEnabled := socketReuseAddress(t, service.listener) != 0; gotEnabled != wantEnabled {
			t.Fatalf("SO_REUSEADDR with reuse-address=%v: got %v", reuseAddress, gotEnabled)
		}
		_ = service.listener.Close()
	}
}
