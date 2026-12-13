// Package logging 输出与 Java 控制台日志兼容的字段，默认使用 JSON 行。
//
// 日期字段严格沿用 Java 的 pattern 片段 yyMMdd HH:mm:ss.SSS：年月日补零、
// 年份使用两位数、毫秒固定三位、使用进程本地时区（与 JVM 默认时区规则一致）。
package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// snowflake 生成与 Java lds.boot.core.util.SnowflakeId 兼容的十进制请求 ID。
// 使用 41 位毫秒时间、10 位节点号和 12 位序列，纪元为 2024-01-01T00:00:00Z。
type snowflake struct {
	mu         sync.Mutex
	workerID   int64
	lastMillis int64
	sequence   int64
}

const (
	snowflakeEpoch   = int64(1704067200000) // 2024-01-01T00:00:00Z
	workerBits       = 10
	sequenceBits     = 12
	maxSequence      = int64(1<<sequenceBits) - 1
	maxElapsedMillis = (int64(1) << 41) - 1
	maxWait          = 10 * time.Millisecond
)

func newSnowflake(workerID int64) *snowflake {
	return &snowflake{workerID: workerID, lastMillis: -1}
}

func (s *snowflake) next() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, err := s.currentMillis()
	if err != nil {
		return "", err
	}
	if now == s.lastMillis && s.sequence == maxSequence {
		now, err = s.awaitNextMillis()
		if err != nil {
			return "", err
		}
	}
	if now == s.lastMillis {
		s.sequence++
	} else {
		s.sequence = 0
	}
	s.lastMillis = now
	id := ((now - snowflakeEpoch) << (workerBits + sequenceBits)) |
		(s.workerID << sequenceBits) | s.sequence
	return strconv.FormatInt(id, 10), nil
}

func (s *snowflake) currentMillis() (int64, error) {
	now := time.Now().UnixMilli()
	if now < snowflakeEpoch || now > snowflakeEpoch+maxElapsedMillis {
		return 0, errors.New("clock is outside the Snowflake timestamp range")
	}
	if now < s.lastMillis {
		return 0, errors.New("clock moved backwards while generating a Snowflake ID")
	}
	return now, nil
}

func (s *snowflake) awaitNextMillis() (int64, error) {
	start := time.Now()
	for {
		now, err := s.currentMillis()
		if err != nil {
			return 0, err
		}
		if now > s.lastMillis {
			return now, nil
		}
		if time.Since(start) >= maxWait {
			return 0, errors.New("Snowflake sequence exhausted and clock did not advance")
		}
		time.Sleep(100 * time.Microsecond)
	}
}

// Level 表示日志输出阈值，数值越小越详细。
type Level int

const (
	LevelTrace Level = iota
	LevelDebug
	LevelInfo
	LevelWarn
	LevelError
	LevelOff
)

// ParseLevel 解析日志级别名称（不区分大小写）。
func ParseLevel(value string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "trace":
		return LevelTrace, nil
	case "debug":
		return LevelDebug, nil
	case "info":
		return LevelInfo, nil
	case "warn":
		return LevelWarn, nil
	case "error":
		return LevelError, nil
	case "off":
		return LevelOff, nil
	default:
		return LevelInfo, errors.New("logging.level must be one of trace, debug, info, warn, error, off")
	}
}

// String 返回标准大写或小写级别名称。
func (l Level) String() string {
	switch l {
	case LevelTrace:
		return "trace"
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	case LevelOff:
		return "off"
	default:
		return "info"
	}
}

// Logger 是并发安全的日志输出器。
type Logger struct {
	mu       sync.Mutex
	out      io.Writer
	buf      bytes.Buffer
	enc      *json.Encoder
	format   string
	level    Level
	requests *snowflake
}

// New 创建日志器。format 为 "json" 或 "text"，workerID 用于生成请求 ID。
func New(format string, debug bool, workerID int64, out io.Writer) *Logger {
	level := LevelInfo
	if debug {
		level = LevelDebug
	}
	return NewWithLevel(format, level, workerID, out)
}

// NewWithLevel 按完整日志级别阈值创建日志器。
func NewWithLevel(format string, level Level, workerID int64, out io.Writer) *Logger {
	if out == nil {
		out = os.Stdout
	}
	if strings.ToLower(format) == "text" {
		format = "text"
	} else {
		format = "json"
	}
	if level < LevelTrace || level > LevelOff {
		level = LevelInfo
	}
	l := &Logger{
		out:      out,
		format:   format,
		level:    level,
		requests: newSnowflake(workerID),
	}
	if format == "json" {
		l.enc = json.NewEncoder(&l.buf)
		l.enc.SetEscapeHTML(false)
	}
	return l
}

// DebugEnabled 返回是否输出 DEBUG 及更详细日志。
func (l *Logger) DebugEnabled() bool {
	return l.level <= LevelDebug
}

// Enabled 返回指定级别是否允许输出。
func (l *Logger) Enabled(level Level) bool {
	return level < LevelOff && l.level <= level
}

// NextRequestID 生成一条请求的十进制 ID。
func (l *Logger) NextRequestID() (string, error) {
	return l.requests.next()
}

// Trace 输出 TRACE 日志。
func (l *Logger) Trace(requestID, thread, loggerName, message string) {
	if l.level > LevelTrace {
		return
	}
	_, _, line, _ := runtime.Caller(1)
	l.write("TRACE", requestID, thread, loggerName, line, message)
}

// Debug 输出 DEBUG 日志。
func (l *Logger) Debug(requestID, thread, loggerName, message string) {
	if l.level > LevelDebug {
		return
	}
	_, _, line, _ := runtime.Caller(1)
	l.write("DEBUG", requestID, thread, loggerName, line, message)
}

// Info 输出 INFO 日志。
func (l *Logger) Info(requestID, thread, loggerName, message string) {
	if l.level > LevelInfo {
		return
	}
	_, _, line, _ := runtime.Caller(1)
	l.write("INFO", requestID, thread, loggerName, line, message)
}

// Warn 输出 WARN 日志。
func (l *Logger) Warn(requestID, thread, loggerName, message string) {
	if l.level > LevelWarn {
		return
	}
	_, _, line, _ := runtime.Caller(1)
	l.write("WARN", requestID, thread, loggerName, line, message)
}

// Error 输出 ERROR 日志。
func (l *Logger) Error(requestID, thread, loggerName, message string) {
	if l.level > LevelError {
		return
	}
	_, _, line, _ := runtime.Caller(1)
	l.write("ERROR", requestID, thread, loggerName, line, message)
}

type jsonEntry struct {
	Date      string `json:"date"`
	Level     string `json:"level"`
	RequestID string `json:"requestId"`
	Thread    string `json:"thread"`
	Logger    string `json:"logger"`
	Line      int    `json:"line"`
	Message   string `json:"message"`
}

func (l *Logger) write(level, requestID, thread, loggerName string, line int, message string) {
	if thread == "" {
		thread = "main"
	}
	if loggerName == "" {
		loggerName = "racal"
	}
	date := time.Now().Format("060102 15:04:05.000")
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Reset()
	if l.format == "text" {
		fmt.Fprintf(&l.buf, "%s %5s [%s %s] %s:%d - %s\n",
			date, level, requestID, thread, loggerName, line, message)
	} else {
		entry := jsonEntry{
			Date:      date,
			Level:     level,
			RequestID: requestID,
			Thread:    thread,
			Logger:    loggerName,
			Line:      line,
			Message:   message,
		}
		_ = l.enc.Encode(entry)
	}
	_, _ = l.out.Write(l.buf.Bytes())
}
