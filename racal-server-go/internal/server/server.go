// Package server 实现 TCP 监听、连接限额和每轮读写时限。
package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"racal-server-go/internal/command"
	"racal-server-go/internal/config"
	"racal-server-go/internal/logging"
	"racal-server-go/internal/protocol"
)

const (
	shutdownGrace = 5 * time.Second
	acceptBackoff = 100 * time.Millisecond
)

// Server 持有监听端口和所有活动连接。
type Server struct {
	config     *config.Config
	dispatcher *command.Dispatcher
	logger     *logging.Logger

	listener net.Listener

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	stopped bool
	stopCh  chan struct{}
	stopOne sync.Once
	wg      sync.WaitGroup

	nextConnectionID atomic.Uint64
}

// New 创建服务实例但暂不监听。
func New(cfg *config.Config, dispatcher *command.Dispatcher, logger *logging.Logger) *Server {
	return &Server{
		config:     cfg,
		dispatcher: dispatcher,
		logger:     logger,
		conns:      map[net.Conn]struct{}{},
		stopCh:     make(chan struct{}),
	}
}

// Bind 绑定监听端口。测试可以先 Bind 再读取 Addr，然后启动 Run。
func (s *Server) Bind() error {
	if s.listener != nil {
		return nil
	}
	port := s.config.ListenerPort("racal")
	listener, err := listenTCP(s.config.Host, port, s.config.Backlog, s.config.ReuseAddress)
	if err != nil {
		address := net.JoinHostPort(s.config.Host, strconv.Itoa(port))
		return fmt.Errorf("cannot bind %s: %w", address, err)
	}
	s.listener = listener
	return nil
}

// Run 监听端口并处理连接，直到 ctx 被取消。
func (s *Server) Run(ctx context.Context) error {
	if !s.config.Enabled {
		// Java 的非 Web 应用在 Endpoint 未启用时启动完成后立即退出。
		s.logger.Info("", "main", "racal",
			"TCP listener disabled")
		return nil
	}

	if err := s.Bind(); err != nil {
		return err
	}
	actualAddress := s.listener.Addr().(*net.TCPAddr)
	logAddress := net.JoinHostPort(s.config.Host, strconv.Itoa(actualAddress.Port))
	s.logger.Info("", "main", "racal.server",
		fmt.Sprintf("Racal listening on %s", logAddress))

	contextDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			s.initiateStop()
		case <-contextDone:
		}
	}()
	defer close(contextDone)

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if s.isStopping() || errors.Is(err, net.ErrClosed) {
				break
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(acceptBackoff)
				continue
			}
			// 非临时 Accept 失败是进程级错误，不能当作正常退出。
			s.initiateStop()
			s.drain()
			return fmt.Errorf("accept failed: %w", err)
		}
		s.accept(conn)
	}

	s.initiateStop()
	s.drain()
	s.logger.Info("", "main", "racal", "server stopped")
	return nil
}

// Addr 返回实际监听地址，供测试使用。
func (s *Server) Addr() net.Addr {
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func (s *Server) accept(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(s.config.TCPNoDelay)
	}

	s.mu.Lock()
	if s.stopped || len(s.conns) >= s.config.MaxConnections {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	s.conns[conn] = struct{}{}
	s.wg.Add(1)
	connectionID := fmt.Sprintf("%08x", s.nextConnectionID.Add(1))
	s.mu.Unlock()

	go s.handleConnection(conn, connectionID)
}

func (s *Server) handleConnection(conn net.Conn, connectionID string) {
	connection := newConnection(s, conn, connectionID)
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logger.Error("", connection.thread, "racal.connection",
				fmt.Sprintf("racal connection panicked: %v", recovered))
		}
		connection.close()
		<-connection.writerDone
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		s.wg.Done()
	}()

	go connection.writeLoop()
	go connection.deadlineLoop()
	connection.readLoop()
	<-connection.writerDone
}

// queuedFrame 是一条已处理但尚未完成写出的应答。
type queuedFrame struct {
	data     []byte
	deadline time.Time
}

// connection 复刻 Java RacalServerHandler 的应答队列语义：
// 写出按请求顺序执行，最老一条未完成应答的期限和当前读取期限共同限制处理。
type connection struct {
	server *Server
	conn   net.Conn
	id     string
	thread string

	highWater int
	mu        sync.Mutex
	cond      *sync.Cond

	queue          []queuedFrame
	pendingBytes   int
	readDeadline   time.Time
	inputClosed    bool
	closed         bool
	deadlineChange chan struct{}
	done           chan struct{}
	writerDone     chan struct{}
}

func newConnection(server *Server, conn net.Conn, id string) *connection {
	c := &connection{
		server:         server,
		conn:           conn,
		id:             id,
		thread:         "racal-connection-" + id,
		highWater:      server.config.WriteBufferHighBytes,
		readDeadline:   time.Now().Add(server.config.FrameTimeout),
		deadlineChange: make(chan struct{}, 1),
		done:           make(chan struct{}),
		writerDone:     make(chan struct{}),
	}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *connection) readLoop() {
	reader := bufio.NewReader(c.conn)
	for {
		if c.server.isStopping() {
			c.finishInput()
			return
		}
		if c.waitForRead(reader) {
			return
		}

		var header [protocol.HeaderLength]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			c.handleReadError(err)
			return
		}
		length := int(binary.BigEndian.Uint16(header[:]))
		if length > protocol.MaxPayloadLength {
			// LDS 解码器在长度非法时先抛异常，不会进入请求日志。
			c.server.logger.Debug("", c.thread, "racal.frame",
				fmt.Sprintf("Invalid frame length: %d", length))
			c.close()
			return
		}

		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(reader, payload); err != nil {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				c.handleReadError(err)
				return
			}
		}

		if c.remaining() <= 0 {
			c.expire()
			return
		}

		var requestID string
		if c.server.logger.DebugEnabled() {
			var err error
			requestID, err = c.server.logger.NextRequestID()
			if err != nil {
				c.server.logger.Error("", c.thread, "racal.logging",
					fmt.Sprintf("cannot generate request id: %v", err))
				c.close()
				return
			}
		}
		response, parseError := c.server.dispatcher.Dispatch(payload, c.id, requestID, c.thread)
		if parseError != nil {
			c.close()
			return
		}
		if c.remaining() <= 0 {
			c.expire()
			return
		}

		frame, err := protocol.EncodeFrame(response)
		if err != nil {
			c.close()
			return
		}

		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		// 队列里保存的是提交这条应答时的读取期限；随后立即续期下一次读取。
		c.queue = append(c.queue, queuedFrame{data: frame, deadline: c.readDeadline})
		c.pendingBytes += len(frame)
		c.readDeadline = time.Now().Add(c.server.config.FrameTimeout)
		c.mu.Unlock()
		c.cond.Signal()
		c.notifyDeadlineChanged()
	}
}

func (c *connection) writeLoop() {
	defer close(c.writerDone)
	for {
		c.mu.Lock()
		for !c.closed && len(c.queue) == 0 && !c.inputClosed {
			c.cond.Wait()
		}
		if c.closed {
			c.mu.Unlock()
			return
		}
		if len(c.queue) == 0 {
			// 对端已半关闭且所有应答写完，Java 在这里关闭连接。
			c.mu.Unlock()
			c.close()
			return
		}
		item := c.queue[0]
		c.mu.Unlock()

		_ = c.conn.SetWriteDeadline(item.deadline)
		err := writeAll(c.conn, item.data)

		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		c.queue[0] = queuedFrame{}
		c.queue = c.queue[1:]
		c.pendingBytes -= len(item.data)
		drain := c.inputClosed && len(c.queue) == 0
		c.mu.Unlock()
		c.cond.Broadcast()
		c.notifyDeadlineChanged()

		if err != nil {
			if isTimeout(err) || !time.Now().Before(item.deadline) {
				c.expire()
			} else {
				c.close()
			}
			return
		}
		if !item.deadline.After(time.Now()) {
			// Java 写完成监听器检查该条应答提交时的绝对期限。
			c.expire()
			return
		}
		if drain {
			c.close()
			return
		}
	}
}

func (c *connection) deadlineLoop() {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		deadline := c.readDeadline
		if len(c.queue) > 0 {
			deadline = c.queue[0].deadline
		}
		wait := time.Until(deadline)
		if wait <= 0 {
			c.markClosed()
			c.mu.Unlock()
			_ = c.conn.Close()
			return
		}
		c.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-c.done:
			timer.Stop()
			return
		case <-c.deadlineChange:
			timer.Stop()
		case <-timer.C:
			// 重新读取期限，避免定时器和续期同时发生时误关连接。
		}
	}
}

func (c *connection) handleReadError(err error) {
	if c.server.isStopping() {
		c.finishInput()
		return
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return
	}
	if errors.Is(err, io.EOF) {
		// 干净半关闭：停止接入，等待已排队的应答按序写完后再关闭。
		c.finishInput()
		return
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		// 半帧 EOF 交给解码器异常路径，和 Java 一样立即关闭。
		c.close()
		return
	}
	if isTimeout(err) {
		c.expire()
		return
	}
	c.close()
}

func (c *connection) finishInput() {
	c.mu.Lock()
	c.inputClosed = true
	c.mu.Unlock()
	c.cond.Broadcast()
}

// waitForRead pauses socket reads at the high watermark. Java also closes if
// its decoder has already read another complete frame in the current batch.
func (c *connection) waitForRead(reader *bufio.Reader) bool {
	c.mu.Lock()
	if !c.closed && c.pendingBytes > c.highWater {
		if header, _ := reader.Peek(min(reader.Buffered(), protocol.HeaderLength)); len(header) == protocol.HeaderLength &&
			reader.Buffered() >= protocol.HeaderLength+int(binary.BigEndian.Uint16(header)) {
			c.markClosed()
			c.mu.Unlock()
			_ = c.conn.Close()
			return true
		}
		for !c.closed && !c.server.isStopping() && c.pendingBytes > c.highWater/2 {
			c.cond.Wait()
		}
	}
	closed := c.closed
	c.mu.Unlock()
	if !closed && c.server.isStopping() {
		c.finishInput()
		return true
	}
	return closed
}

func (c *connection) remaining() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	deadline := c.readDeadline
	if len(c.queue) > 0 {
		deadline = c.queue[0].deadline
	}
	return time.Until(deadline)
}

func (c *connection) notifyDeadlineChanged() {
	select {
	case c.deadlineChange <- struct{}{}:
	default:
	}
}

// close 立即关闭连接并放弃尚未写出的应答。
func (c *connection) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.markClosed()
	c.mu.Unlock()
	_ = c.conn.Close()
}

// expire 处理 Java 的 checkDeadline/expire：超时后关闭连接。
func (c *connection) expire() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.markClosed()
	c.mu.Unlock()
	_ = c.conn.Close()
}

// markClosed requires the connection lock.
func (c *connection) markClosed() {
	c.closed = true
	close(c.done)
	c.cond.Broadcast()
}

func isTimeout(err error) bool {
	var netError net.Error
	return errors.As(err, &netError) && netError.Timeout()
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		written, err := conn.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func (s *Server) isStopping() bool {
	select {
	case <-s.stopCh:
		return true
	default:
		return false
	}
}

// initiateStop 停止接入，并唤醒阻塞在读取上的连接。
func (s *Server) initiateStop() {
	s.stopOne.Do(func() {
		s.mu.Lock()
		s.stopped = true
		close(s.stopCh)
		if s.listener != nil {
			_ = s.listener.Close()
		}
		conns := make([]net.Conn, 0, len(s.conns))
		for conn := range s.conns {
			conns = append(conns, conn)
		}
		s.mu.Unlock()
		for _, conn := range conns {
			_ = conn.SetReadDeadline(time.Now())
		}
	})
}

// drain 最多等待 5 秒让已开始的写入完成，之后强制关闭剩余连接。
func (s *Server) drain() {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-time.After(shutdownGrace):
		s.logger.Warn("", "main", "racal",
			"shutdown grace expired; closing remaining connections")
	}

	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	<-done
}
