package protocol

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	frame, err := EncodeFrame([]byte("ND00"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frame, []byte{0, 4, 'N', 'D', '0', '0'}) {
		t.Fatalf("unexpected frame: %x", frame)
	}
	length, err := DecodeLength(frame[:2])
	if err != nil {
		t.Fatal(err)
	}
	if length != 4 {
		t.Fatalf("unexpected length: %d", length)
	}
}

func TestFrameRejectsInvalidLengths(t *testing.T) {
	if _, err := DecodeLength([]byte{0xFF, 0xFF}); err == nil {
		t.Fatal("0xFFFF 应被拒绝")
	}
	if _, err := DecodeLength([]byte{0}); err == nil {
		t.Fatal("不足两字节应被拒绝")
	}
	if _, err := EncodeFrame(make([]byte, 32768)); err == nil {
		t.Fatal("超长响应应被拒绝")
	}
}

func TestParsesRequestAndBuildsResponseCode(t *testing.T) {
	request, err := ParseRequest([]byte("NC"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if request.CodeText() != "NC" || string(request.ResponseCode[:]) != "ND" || len(request.Body) != 0 {
		t.Fatalf("unexpected request: %+v", request)
	}

	request, err = ParseRequest([]byte("HEADA0hello"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if string(request.Head) != "HEAD" || request.CodeText() != "A0" || string(request.Body) != "hello" {
		t.Fatalf("unexpected request: %+v", request)
	}

	if _, err := ParseRequest([]byte("N"), 0); err == nil {
		t.Fatal("缺少完整命令码应被拒绝")
	}
}

func TestResponseCodeWrapsByte(t *testing.T) {
	request, err := ParseRequest([]byte{'N', 0xFF}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if request.ResponseCode[0] != 'N' || request.ResponseCode[1] != 0x00 {
		t.Fatalf("unexpected wrapped response code: %x", request.ResponseCode)
	}
}

func TestResponseBuildsStatusAndHead(t *testing.T) {
	request, err := ParseRequest([]byte("NC"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(BuildResponse(request, nil, false)); got != "ND00" {
		t.Fatalf("unexpected success: %q", got)
	}
	if got := string(BuildResponse(request, []byte("ignored"), true)); got != "ND15" {
		t.Fatalf("unexpected error: %q", got)
	}
}

func TestFieldReaderReadsSequentialFields(t *testing.T) {
	body := []byte("1001X0123456789abcdeffedcba9876543210008")
	reader := NewFieldReader(body)

	mode, err := reader.Mode("mode")
	if err != nil || mode != '1' {
		t.Fatalf("mode: %q %v", mode, err)
	}
	keyType, err := reader.Text(3, "key type")
	if err != nil || keyType != "001" {
		t.Fatalf("key type: %q %v", keyType, err)
	}
	if !reader.OptionalMarker('X') {
		t.Fatal("应消费 X 标记")
	}
	key, err := reader.HexBytes(32, "working key")
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	if !bytes.Equal(key, expected) {
		t.Fatalf("unexpected key: %x", key)
	}
	length, err := reader.LengthHex(3, "length")
	if err != nil || length != 8 {
		t.Fatalf("length: %d %v", length, err)
	}
	if reader.RemainingSize() != 0 {
		t.Fatalf("unexpected remaining: %d", reader.RemainingSize())
	}
}

func TestFieldReaderRejectsBadInput(t *testing.T) {
	reader := NewFieldReader([]byte("0zz"))
	if _, err := reader.Mode("mode"); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.HexBytes(8, "key"); err == nil {
		t.Fatal("非法十六进制应被拒绝")
	}
	if _, err := NewFieldReader([]byte("2")).Mode("mode"); err == nil {
		t.Fatal("非法模式位应被拒绝")
	}
	if _, err := NewFieldReader([]byte("zzz")).LengthHex(3, "length"); err == nil {
		t.Fatal("非法长度字段应被拒绝")
	}
	if _, err := NewFieldReader([]byte("8000")).LengthHex(4, "length"); err == nil {
		t.Fatal("超出范围的长度应被拒绝")
	}
	if NewFieldReader(nil).OptionalMarker('X') {
		t.Fatal("空请求不应有可选标记")
	}
}

func TestLengthParsingMatchesJavaLongParse(t *testing.T) {
	cases := map[string]int{
		"008":  8,
		"+08":  8,
		"-0":   0,
		"7FFF": 32767,
	}
	for text, expected := range cases {
		got, err := parseHexLength(text)
		if err != nil || got != expected {
			t.Fatalf("%q: got %d, %v", text, got, err)
		}
	}
	for _, text := range []string{"-1", "8000", "zzz", "", "+"} {
		if _, err := parseHexLength(text); err == nil {
			t.Fatalf("%q 应被拒绝", text)
		}
	}
}

func TestTextOfUsesUTF8(t *testing.T) {
	if got := TextOf([]byte("NC00")); got != "NC00" {
		t.Fatalf("NC00: %q", got)
	}
	if got := TextOf([]byte("中文")); got != "中文" {
		t.Fatalf("中文: %q", got)
	}
	if got := TextOf([]byte{0xff, 'A'}); got != "\uFFFD"+"A" {
		t.Fatalf("invalid utf8: %q", got)
	}
}

func TestFormatDataFieldPrefersTextOverHex(t *testing.T) {
	if got := FormatDataField([]byte("NC00")); got != `text="NC00"` {
		t.Fatalf("NC00: %q", got)
	}
	if got := FormatDataField([]byte("中文")); got != `text="中文"` {
		t.Fatalf("中文: %q", got)
	}
	if got := FormatDataField([]byte{0xff, 'A'}); got != "hex=ff41" {
		t.Fatalf("invalid utf8: %q", got)
	}
	if got := FormatDataField([]byte("NC\n")); got != "hex=4e430a" {
		t.Fatalf("control char: %q", got)
	}
	if got := FormatDataField([]byte{'N', 'C', 0xc2, 0x80}); got != "hex=4e43c280" {
		t.Fatalf("C1 control char: %q", got)
	}
}
