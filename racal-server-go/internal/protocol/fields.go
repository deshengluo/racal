package protocol

import "fmt"

// 字段读取时使用的 ASCII 模式位。
const (
	CharZero = '0'
	CharOne  = '1'
)

// FieldReader 按顺序读取请求体字段。越界、非法模式位和非法十六进制
// 都会返回 CommandError。
type FieldReader struct {
	body   []byte
	offset int
}

func NewFieldReader(body []byte) *FieldReader {
	return &FieldReader{body: body}
}

func (r *FieldReader) Offset() int {
	return r.offset
}

func (r *FieldReader) RemainingSize() int {
	return len(r.body) - r.offset
}

func (r *FieldReader) Remaining() []byte {
	remaining := make([]byte, r.RemainingSize())
	copy(remaining, r.body[r.offset:])
	return remaining
}

func (r *FieldReader) RemainingText() string {
	return string(r.body[r.offset:])
}

func (r *FieldReader) slice(size int, field string) ([]byte, error) {
	if size < 0 || r.RemainingSize() < size {
		return nil, FieldError(field, fmt.Sprintf("needs %d bytes but only %d remain",
			size, r.RemainingSize()))
	}
	out := make([]byte, size)
	copy(out, r.body[r.offset:r.offset+size])
	r.offset += size
	return out, nil
}

// Bytes 读取定长原始字节。
func (r *FieldReader) Bytes(size int, field string) ([]byte, error) {
	return r.slice(size, field)
}

// Text 读取定长 ASCII 文本。
func (r *FieldReader) Text(size int, field string) (string, error) {
	raw, err := r.slice(size, field)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// HexBytes 读取 size 个 ASCII 十六进制字符并解码。
func (r *FieldReader) HexBytes(size int, field string) ([]byte, error) {
	text, err := r.Text(size, field)
	if err != nil {
		return nil, err
	}
	return DecodeHex(text, field)
}

// ReadByte 读取一个原始字节。
func (r *FieldReader) ReadOne(field string) (byte, error) {
	raw, err := r.slice(1, field)
	if err != nil {
		return 0, err
	}
	return raw[0], nil
}

// Peek 返回下一个字节但不消费。
func (r *FieldReader) Peek() (byte, error) {
	if r.RemainingSize() == 0 {
		return 0, NewCommandError("request body ended before a required field")
	}
	return r.body[r.offset], nil
}

// PeekAt 返回从当前位置偏移 n 的字节。
func (r *FieldReader) PeekAt(n int) (byte, error) {
	if n < 0 || r.RemainingSize() <= n {
		return 0, NewCommandError(fmt.Sprintf("request body has no byte at offset %d", n))
	}
	return r.body[r.offset+n], nil
}

// OptionalMarker 仅当下一个字节等于 marker 时消费它。
func (r *FieldReader) OptionalMarker(marker byte) bool {
	if r.RemainingSize() > 0 && r.body[r.offset] == marker {
		r.offset++
		return true
	}
	return false
}

// Mode 读取并校验 ASCII '0'/'1' 模式位。
func (r *FieldReader) Mode(field string) (byte, error) {
	value, err := r.ReadOne(field)
	if err != nil {
		return 0, err
	}
	if value != CharZero && value != CharOne {
		return 0, FieldError(field, "must be '0' or '1'")
	}
	return value, nil
}

// ModeEnabled 读取模式位并返回是否为 '1'。
func (r *FieldReader) ModeEnabled(field string) (bool, error) {
	value, err := r.Mode(field)
	if err != nil {
		return false, err
	}
	return value == CharOne, nil
}

// Expect 读取一个字节并要求等于 expected。
func (r *FieldReader) Expect(expected byte, field string) error {
	value, err := r.ReadOne(field)
	if err != nil {
		return err
	}
	if value != expected {
		return FieldError(field, "has an unexpected value")
	}
	return nil
}

// LengthHex 读取固定位数的 ASCII 十六进制长度。与 Java 的
// Long.parseLong(text, 16) 一致，接受可选正负号，值域为 0 至 32767。
func (r *FieldReader) LengthHex(digits int, field string) (int, error) {
	text, err := r.Text(digits, field)
	if err != nil {
		return 0, err
	}
	value, err := parseHexLength(text)
	if err != nil {
		return 0, FieldError(field, err.Error())
	}
	return value, nil
}

func parseHexLength(text string) (int, error) {
	if text == "" {
		return 0, fmt.Errorf("is not a valid hexadecimal length")
	}
	negative := false
	digits := text
	switch text[0] {
	case '+':
		digits = text[1:]
	case '-':
		negative = true
		digits = text[1:]
	}
	if digits == "" {
		return 0, fmt.Errorf("is not a valid hexadecimal length")
	}
	value := 0
	for i := 0; i < len(digits); i++ {
		var digit int
		switch c := digits[i]; {
		case c >= '0' && c <= '9':
			digit = int(c - '0')
		case c >= 'a' && c <= 'f':
			digit = int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			digit = int(c-'A') + 10
		default:
			return 0, fmt.Errorf("is not a valid hexadecimal length")
		}
		value = value*16 + digit
		if value > MaxPayloadLength {
			return 0, fmt.Errorf("is outside the supported length range")
		}
	}
	if negative && value != 0 {
		return 0, fmt.Errorf("is outside the supported length range")
	}
	return value, nil
}

// Data 按输入进制读取 length 字节：hex 时读 2*length 个字符，否则读原始字节。
func (r *FieldReader) Data(length int, hexEncoded bool, field string) ([]byte, error) {
	if length < 0 {
		return nil, FieldError(field, "has a negative length")
	}
	if !hexEncoded {
		return r.Bytes(length, field)
	}
	if length > MaxPayloadLength {
		return nil, FieldError(field, "length overflows")
	}
	return r.HexBytes(length*2, field)
}

// RemainingHexBytes 把剩余全部内容当作 ASCII 十六进制解码。
func (r *FieldReader) RemainingHexBytes(field string) ([]byte, error) {
	decoded, err := DecodeHex(r.RemainingText(), field)
	if err != nil {
		return nil, err
	}
	r.offset = len(r.body)
	return decoded, nil
}

// HexOf 把结果编码为小写 ASCII 十六进制字节。
func HexOf(data []byte) []byte {
	return []byte(EncodeLower(data))
}

// UpperHexOf 把结果编码为大写 ASCII 十六进制字节。
func UpperHexOf(data []byte) []byte {
	return []byte(EncodeUpper(data))
}

// Join 拼接多个结果片段。
func Join(parts ...[]byte) []byte {
	total := 0
	for _, part := range parts {
		total += len(part)
	}
	out := make([]byte, 0, total)
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}
