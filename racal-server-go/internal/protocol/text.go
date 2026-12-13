package protocol

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// TextOf 把字节按 UTF-8 渲染为日志文本，非法字节替换为 U+FFFD。
func TextOf(data []byte) string {
	return strings.ToValidUTF8(string(data), "\uFFFD")
}

// IsPrintableText 判断字节切片是否为无控制字符的合法 UTF-8 文本。
func IsPrintableText(data []byte) bool {
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r == utf8.RuneError && size == 1 {
			return false
		}
		if r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			return false
		}
		data = data[size:]
	}
	return true
}

// FormatDataField 若可无损按文本打印则输出 text="..."，否则回退为 hex=...。
func FormatDataField(data []byte) string {
	if IsPrintableText(data) {
		return fmt.Sprintf("text=\"%s\"", string(data))
	}
	return "hex=" + EncodeLower(data)
}

// SafeBytes 把字节序列转为可打印 ASCII，不可打印字符替换为 '.'。
func SafeBytes(data []byte) string {
	var text strings.Builder
	text.Grow(len(data))
	for _, value := range data {
		if value >= 0x20 && value <= 0x7E {
			text.WriteByte(value)
		} else {
			text.WriteByte('.')
		}
	}
	return text.String()
}

// SafeCode 从报文负载提取可打印的 2 字节命令码，不可打印字符替换为 '.'。
func SafeCode(payload []byte, headLength int) string {
	if headLength < 0 || headLength > len(payload)-CommandCodeSize {
		return ""
	}
	return SafeBytes(payload[headLength : headLength+CommandCodeSize])
}
