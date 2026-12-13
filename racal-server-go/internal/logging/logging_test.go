package logging

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestJSONLogIncludesJavaCompatibleDateField(t *testing.T) {
	var out bytes.Buffer
	logger := New("json", true, 2, &out)
	logger.Info("", "main", "racal", "hello")
	line := strings.TrimSpace(out.String())
	var entry map[string]any
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("invalid JSON log: %v: %s", err, line)
	}
	date, ok := entry["date"].(string)
	if !ok {
		t.Fatalf("missing date field: %s", line)
	}
	pattern := regexp.MustCompile(`^\d{6} \d{2}:\d{2}:\d{2}\.\d{3}$`)
	if !pattern.MatchString(date) {
		t.Fatalf("date field does not match Java yyMMdd HH:mm:ss.SSS: %q", date)
	}
	// 与 Java 一样使用本地时区，并按两位年份输出日期。
	expectedPrefix := time.Now().Format("060102 15:04")
	if !strings.HasPrefix(date, expectedPrefix) {
		t.Fatalf("date field is not local time: %q, expected prefix %q", date, expectedPrefix)
	}
	for _, field := range []string{"level", "requestId", "thread", "logger", "line", "message"} {
		if _, ok := entry[field]; !ok {
			t.Fatalf("missing field %q: %s", field, line)
		}
	}
	if _, ok := entry["traceId"]; ok {
		t.Fatalf("unexpected traceId field: %s", line)
	}
	if entry["message"] != "hello" {
		t.Fatalf("unexpected message: %v", entry["message"])
	}
}

func TestTextLogMatchesJavaPattern(t *testing.T) {
	var out bytes.Buffer
	logger := New("text", false, 2, &out)
	logger.Info("", "main", "racal", "hello")
	line := strings.TrimSpace(out.String())
	pattern := regexp.MustCompile(`^\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}  INFO \[ main\] racal:\d+ - hello$`)
	if !pattern.MatchString(line) {
		t.Fatalf("unexpected text log: %q", line)
	}
}

func TestDebugLevelAndRequestIDs(t *testing.T) {
	var out bytes.Buffer
	logger := New("json", false, 2, &out)
	logger.Debug("", "main", "x", "hidden")
	if out.Len() != 0 {
		t.Fatalf("DEBUG should be disabled: %s", out.String())
	}
	first, err := logger.NextRequestID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := logger.NextRequestID()
	if err != nil {
		t.Fatal(err)
	}
	if first == "" || second == "" || first == second {
		t.Fatalf("request IDs are not unique: %q %q", first, second)
	}
	for _, value := range []string{first, second} {
		for _, c := range value {
			if c < '0' || c > '9' {
				t.Fatalf("request ID is not decimal: %q", value)
			}
		}
	}
}

func TestSnowflakeUsesLDSJavaEpochAndWorkerBits(t *testing.T) {
	generator := newSnowflake(7)
	text, err := generator.next()
	if err != nil {
		t.Fatal(err)
	}
	id, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if worker := (id >> sequenceBits) & ((1 << workerBits) - 1); worker != 7 {
		t.Fatalf("worker id bits: got %d", worker)
	}
	millis := (id >> (workerBits + sequenceBits)) + snowflakeEpoch
	now := time.Now().UnixMilli()
	if millis < now-5000 || millis > now+5000 {
		t.Fatalf("snowflake timestamp is not near now: id millis %d, now %d", millis, now)
	}
	second, err := generator.next()
	if err != nil {
		t.Fatal(err)
	}
	if second == text {
		t.Fatal("snowflake ids should be strictly increasing")
	}
}

func TestLogLevelThresholds(t *testing.T) {
	emitAll := func(level Level) string {
		var out bytes.Buffer
		logger := NewWithLevel("text", level, 2, &out)
		logger.Trace("", "main", "x", "trace-msg")
		logger.Debug("", "main", "x", "debug-msg")
		logger.Info("", "main", "x", "info-msg")
		logger.Warn("", "main", "x", "warn-msg")
		logger.Error("", "main", "x", "error-msg")
		return out.String()
	}

	if got := emitAll(LevelTrace); !strings.Contains(got, "TRACE") || !strings.Contains(got, "DEBUG") ||
		!strings.Contains(got, "INFO") || !strings.Contains(got, "WARN") || !strings.Contains(got, "ERROR") {
		t.Fatalf("trace should emit all levels: %q", got)
	}
	if got := emitAll(LevelDebug); strings.Contains(got, "TRACE") || !strings.Contains(got, "DEBUG") ||
		!strings.Contains(got, "INFO") {
		t.Fatalf("debug should emit debug..error only: %q", got)
	}
	if got := emitAll(LevelInfo); strings.Contains(got, "TRACE") || strings.Contains(got, "DEBUG") ||
		!strings.Contains(got, "INFO") || !strings.Contains(got, "WARN") || !strings.Contains(got, "ERROR") {
		t.Fatalf("info should emit info..error only: %q", got)
	}
	if got := emitAll(LevelWarn); strings.Contains(got, "INFO") || !strings.Contains(got, "WARN") ||
		!strings.Contains(got, "ERROR") {
		t.Fatalf("warn should suppress info and emit warn/error: %q", got)
	}
	if got := emitAll(LevelError); strings.Contains(got, "INFO") || strings.Contains(got, "WARN") ||
		!strings.Contains(got, "ERROR") {
		t.Fatalf("error should emit error only: %q", got)
	}
	if got := emitAll(LevelOff); got != "" {
		t.Fatalf("off should be silent: %q", got)
	}

	if !NewWithLevel("json", LevelTrace, 2, nil).DebugEnabled() {
		t.Fatal("trace should enable debug logging")
	}
	if NewWithLevel("json", LevelWarn, 2, nil).DebugEnabled() {
		t.Fatal("warn should not enable debug logging")
	}
	if _, err := ParseLevel("verbose"); err == nil {
		t.Fatal("invalid log level should fail")
	}
}
