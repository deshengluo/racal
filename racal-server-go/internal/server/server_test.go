package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"racal-server-go/internal/command"
	"racal-server-go/internal/config"
	"racal-server-go/internal/logging"
)

var syntheticKeys = map[string]string{
	"000": "000102030405060708090a0b0c0d0e0f",
	"001": "101112131415161718191a1b1c1d1e1f",
	"002": "505152535455565758595a5b5c5d5e5f",
	"003": "202122232425262728292a2b2c2d2e2f",
	"008": "303132333435363738393a3b3c3d3e3f",
	"00A": "404142434445464748494a4b4c4d4e4f",
}

func startTestServer(t *testing.T, timeout time.Duration, headLength, maxConnections int) (*Server, net.Addr) {
	t.Helper()
	cfg := config.Default()
	cfg.Host = "127.0.0.1"
	cfg.Port = 0
	cfg.FrameTimeout = timeout
	cfg.HeadLength = headLength
	cfg.MaxConnections = maxConnections
	cfg.MasterKeys = syntheticKeys
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	logger := logging.New("json", false, 2, io.Discard)
	dispatcher, err := command.NewDispatcher(headLength,
		command.Create(cfg.Keys, &config.DeterministicKeySource{}), logger)
	if err != nil {
		t.Fatal(err)
	}
	service := New(cfg, dispatcher, logger)
	if err := service.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- service.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("server did not stop")
		}
	})
	return service, service.Addr()
}

func connect(t *testing.T, address net.Addr) *net.TCPConn {
	t.Helper()
	conn, err := net.Dial("tcp", address.String())
	if err != nil {
		t.Fatal(err)
	}
	tcp := conn.(*net.TCPConn)
	_ = tcp.SetNoDelay(true)
	_ = tcp.SetReadDeadline(time.Now().Add(3 * time.Second))
	return tcp
}

func frame(payload []byte) []byte {
	out := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(out[:2], uint16(len(payload)))
	copy(out[2:], payload)
	return out
}

func writeFrame(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	if _, err := conn.Write(frame(payload)); err != nil {
		t.Fatal(err)
	}
}

func readFrame(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatal(err)
	}
	length := int(binary.BigEndian.Uint16(header))
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func assertClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	_, err := conn.Read(one[:])
	if err == nil {
		t.Fatal("connection should be closed")
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("connection was not closed before the test deadline")
	}
}

func TestLongConnectionHandlesMultipleFramesAndErrors(t *testing.T) {
	_, address := startTestServer(t, 2*time.Second, 0, 4096)
	conn := connect(t, address)
	defer conn.Close()

	cases := []struct {
		request string
		want    string
	}{
		{"NC", "ND00"},
		{"NO", "NP00"},
		{"ZZ", "Z[15"},
		{"A0", "A115"},
		{"A6999", "A715"},
		{"NC", "ND00"},
	}
	for _, item := range cases {
		writeFrame(t, conn, []byte(item.request))
		if got := string(readFrame(t, conn)); got != item.want {
			t.Fatalf("%s: got %q, want %q", item.request, got, item.want)
		}
	}
}

func TestFragmentedAndCoalescedFrames(t *testing.T) {
	_, address := startTestServer(t, 2*time.Second, 0, 4096)
	conn := connect(t, address)
	defer conn.Close()

	for _, value := range frame([]byte("NC")) {
		if _, err := conn.Write([]byte{value}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if got := string(readFrame(t, conn)); got != "ND00" {
		t.Fatalf("fragmented: %q", got)
	}

	combined := append(frame([]byte("NC")), frame([]byte("NO"))...)
	if _, err := conn.Write(combined); err != nil {
		t.Fatal(err)
	}
	if got := string(readFrame(t, conn)); got != "ND00" {
		t.Fatalf("coalesced first: %q", got)
	}
	if got := string(readFrame(t, conn)); got != "NP00" {
		t.Fatalf("coalesced second: %q", got)
	}
}

func TestZeroOversizedAndMissingCommandCloseConnection(t *testing.T) {
	_, address := startTestServer(t, 2*time.Second, 0, 4096)

	zero := connect(t, address)
	defer zero.Close()
	if _, err := zero.Write([]byte{0, 0}); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, zero)

	oversized := connect(t, address)
	defer oversized.Close()
	if _, err := oversized.Write([]byte{0xFF, 0xFF}); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, oversized)

	tooLarge := connect(t, address)
	defer tooLarge.Close()
	if _, err := tooLarge.Write([]byte{0x80, 0x00}); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, tooLarge)

	short := connect(t, address)
	defer short.Close()
	writeFrame(t, short, []byte("N"))
	assertClosed(t, short)
}

func TestMaximumFramePayloadIsAccepted(t *testing.T) {
	_, address := startTestServer(t, 2*time.Second, 0, 4096)
	conn := connect(t, address)
	defer conn.Close()

	payload := make([]byte, 32767)
	copy(payload, "NC")
	writeFrame(t, conn, payload)
	if got := string(readFrame(t, conn)); got != "ND00" {
		t.Fatalf("maximum frame: %q", got)
	}
}

func TestHalfFrameEOFClosesConnection(t *testing.T) {
	_, address := startTestServer(t, 2*time.Second, 0, 4096)
	conn := connect(t, address)
	defer conn.Close()

	if _, err := conn.Write([]byte{0x00, 0x04, 'N'}); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, conn)
}

func TestNonZeroHeadIsEchoedAsRawBytes(t *testing.T) {
	_, address := startTestServer(t, 2*time.Second, 4, 4096)
	conn := connect(t, address)
	defer conn.Close()

	head := []byte{0x00, 0xFF, 'A', 'B'}
	payload := append(append([]byte{}, head...), []byte("NC")...)
	writeFrame(t, conn, payload)
	want := append(append([]byte{}, head...), []byte("ND00")...)
	if got := readFrame(t, conn); string(got) != string(want) {
		t.Fatalf("head echo: %x, want %x", got, want)
	}
}

func TestIdleConnectionTimesOut(t *testing.T) {
	_, address := startTestServer(t, 300*time.Millisecond, 0, 4096)
	conn := connect(t, address)
	defer conn.Close()

	started := time.Now()
	assertClosed(t, conn)
	elapsed := time.Since(started)
	if elapsed < 200*time.Millisecond {
		t.Fatalf("closed too early: %s", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("closed too late: %s", elapsed)
	}
}

func TestFragmentedHeaderDoesNotExtendDeadline(t *testing.T) {
	_, address := startTestServer(t, 1000*time.Millisecond, 0, 4096)
	conn := connect(t, address)
	defer conn.Close()

	if _, err := conn.Write([]byte{0x00}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	_, _ = conn.Write([]byte{0x02})
	afterSecond := time.Now()
	assertClosed(t, conn)
	if elapsed := time.Since(afterSecond); elapsed > 700*time.Millisecond {
		t.Fatalf("fragment renewed the deadline: %s", elapsed)
	}
}

func TestMaxConnectionsRejectedAndReclaimed(t *testing.T) {
	_, address := startTestServer(t, 2*time.Second, 0, 1)
	admitted := connect(t, address)
	defer admitted.Close()
	writeFrame(t, admitted, []byte("NC"))
	if got := string(readFrame(t, admitted)); got != "ND00" {
		t.Fatalf("admitted: %q", got)
	}

	rejected := connect(t, address)
	_ = rejected.SetReadDeadline(time.Now().Add(2 * time.Second))
	assertClosed(t, rejected)
	_ = rejected.Close()

	writeFrame(t, admitted, []byte("NO"))
	if err := admitted.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got := string(readFrame(t, admitted)); got != "NP00" {
		t.Fatalf("half-close response: %q", got)
	}
	assertClosed(t, admitted)

	replacement := connect(t, address)
	defer replacement.Close()
	writeFrame(t, replacement, []byte("NC"))
	if got := string(readFrame(t, replacement)); got != "ND00" {
		t.Fatalf("replacement: %q", got)
	}
}

func TestShutdownClosesActiveConnections(t *testing.T) {
	service, address := startTestServer(t, 30*time.Second, 0, 4096)
	conn := connect(t, address)
	defer conn.Close()
	if _, err := conn.Write([]byte{0x00}); err != nil {
		t.Fatal(err)
	}

	// 直接触发停止逻辑，模拟进程收到 SIGINT/SIGTERM。
	service.initiateStop()
	assertClosed(t, conn)
}

type writeStartedConn struct {
	net.Conn
	started chan struct{}
}

func (c writeStartedConn) Write(p []byte) (int, error) {
	close(c.started)
	return c.Conn.Write(p)
}

func TestShutdownDrainsQueuedResponse(t *testing.T) {
	cfg := config.Default()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	logger := logging.New("json", false, 2, io.Discard)
	service := New(cfg, newTestDispatcher(t, cfg, logger), logger)
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	service.accept(writeStartedConn{Conn: local, started: started})
	writeFrame(t, peer, []byte("NC"))
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("response write did not start")
	}
	service.initiateStop()
	if got := string(readFrame(t, peer)); got != "ND00" {
		t.Fatalf("response during shutdown: %q", got)
	}
	assertClosed(t, peer)
}

func TestConcurrentConnectionsAreIndependent(t *testing.T) {
	_, address := startTestServer(t, 2*time.Second, 0, 4096)
	done := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() {
			conn, err := net.Dial("tcp", address.String())
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			for j := 0; j < 5; j++ {
				if _, err := conn.Write(frame([]byte("NC"))); err != nil {
					done <- err
					return
				}
				header := make([]byte, 2)
				if _, err := io.ReadFull(conn, header); err != nil {
					done <- err
					return
				}
				length := int(binary.BigEndian.Uint16(header))
				payload := make([]byte, length)
				if _, err := io.ReadFull(conn, payload); err != nil {
					done <- err
					return
				}
				if string(payload) != "ND00" {
					done <- fmt.Errorf("unexpected response %q", payload)
					return
				}
			}
			done <- nil
		}()
	}
	for i := 0; i < 4; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func newTestDispatcher(t *testing.T, cfg *config.Config, logger *logging.Logger) *command.Dispatcher {
	t.Helper()
	dispatcher, err := command.NewDispatcher(cfg.HeadLength,
		command.Create(cfg.Keys, &config.DeterministicKeySource{}), logger)
	if err != nil {
		t.Fatal(err)
	}
	return dispatcher
}

func TestPortMapOverridesBasePortIncludingZero(t *testing.T) {
	cfg := config.Default()
	cfg.Host = "127.0.0.1"
	cfg.Port = 10081
	cfg.PortMap = map[string]int{"racal": 0}
	cfg.MasterKeys = syntheticKeys
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	logger := logging.New("json", false, 2, io.Discard)
	service := New(cfg, newTestDispatcher(t, cfg, logger), logger)
	if err := service.Bind(); err != nil {
		t.Fatal(err)
	}
	defer service.listener.Close()

	address := service.Addr().(*net.TCPAddr)
	if address.Port == 0 || address.Port == cfg.Port {
		t.Fatalf("port-map.racal=0 should bind an ephemeral port, got %d", address.Port)
	}
}

func TestDisabledServerExitsImmediately(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = false
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	logger := logging.New("json", false, 2, io.Discard)
	service := New(cfg, nil, logger)
	done := make(chan error, 1)
	go func() { done <- service.Run(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("disabled server should exit immediately like the Java non-web app")
	}
}

type failingListener struct{}

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("accept exploded") }
func (failingListener) Close() error              { return nil }
func (failingListener) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4zero} }

func TestFatalAcceptErrorIsReturned(t *testing.T) {
	cfg := config.Default()
	cfg.MasterKeys = syntheticKeys
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	logger := logging.New("json", false, 2, io.Discard)
	service := New(cfg, nil, logger)
	service.listener = failingListener{}
	err := service.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "accept failed") {
		t.Fatalf("fatal accept error should fail the server: %v", err)
	}
}

type testAddr string

func (a testAddr) Network() string { return "tcp" }
func (a testAddr) String() string  { return string(a) }

// blockingConn 的 Read 立即返回预置报文，Write 一直阻塞直到连接被关闭，
// 用于稳定复现慢读客户端造成的写队列积压。
type blockingConn struct {
	reader    *bytes.Reader
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *blockingConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *blockingConn) Write(p []byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}
func (c *blockingConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (c *blockingConn) LocalAddr() net.Addr              { return testAddr("local") }
func (c *blockingConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (c *blockingConn) SetDeadline(time.Time) error      { return nil }
func (c *blockingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *blockingConn) SetWriteDeadline(time.Time) error { return nil }

func TestSlowReaderBackpressureBoundsTheWriteQueue(t *testing.T) {
	cfg := config.Default()
	cfg.Host = "127.0.0.1"
	cfg.Port = 0
	cfg.FrameTimeout = 10 * time.Second
	cfg.HeadLength = 2000
	cfg.WriteBufferHighBytes = 1024
	cfg.MasterKeys = syntheticKeys
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	logger := logging.New("json", false, 2, io.Discard)
	service := New(cfg, newTestDispatcher(t, cfg, logger), logger)

	payload := make([]byte, cfg.HeadLength+2)
	copy(payload[cfg.HeadLength:], "NC")
	conn := &blockingConn{
		reader: bytes.NewReader(bytes.Repeat(frame(payload), 3)),
		closed: make(chan struct{}),
	}

	service.mu.Lock()
	service.conns[conn] = struct{}{}
	service.wg.Add(1)
	service.mu.Unlock()

	done := make(chan struct{})
	go func() {
		service.handleConnection(conn, "backpressure")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("connection did not close after exceeding the write high watermark")
	}
	select {
	case <-conn.closed:
	default:
		t.Fatal("connection should be closed")
	}
}
