// Package protocol 实现 Racal 报文帧格式和各指令共用的顺序字段读取器。
package protocol

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// EncodeLower 返回小写 ASCII 十六进制，对应 Java 的 HexFormat.of().formatHex。
func EncodeLower(data []byte) string {
	return hex.EncodeToString(data)
}

// EncodeUpper 返回大写 ASCII 十六进制，对应 Java 的 HexFormat.of().withUpperCase()。
func EncodeUpper(data []byte) string {
	return strings.ToUpper(hex.EncodeToString(data))
}

// DecodeHex 解码 ASCII 十六进制字段。奇数长度或非法字符会返回业务错误，
// 错误消息以 "field " 开头，便于分发器归类。
func DecodeHex(text, field string) ([]byte, error) {
	decoded, err := hex.DecodeString(text)
	if err != nil {
		return nil, FieldError(field, "is not valid hexadecimal")
	}
	return decoded, nil
}

// CommandError 对应 Java 的 CommandException，属于业务错误：
// 分发器统一返回状态码 "15" 并保持连接，不回显任何字段内容。
type CommandError struct {
	Message string
}

func (e *CommandError) Error() string {
	return e.Message
}

// NewCommandError 创建业务错误。
func NewCommandError(message string) *CommandError {
	return &CommandError{Message: message}
}

// FieldError 创建以 "field " 开头的业务错误，分发器会归类为 field-or-algorithm。
func FieldError(field, detail string) *CommandError {
	return &CommandError{Message: fmt.Sprintf("field %s %s", field, detail)}
}

// ParseError 表示请求无法形成一次可应答交互。传输层收到后会关闭连接且不写响应，
// 对应 Java 的 ParseException。
type ParseError struct {
	Category string
}

func (e *ParseError) Error() string {
	return e.Category
}

// NewParseError 创建需要关闭连接的解析错误。
func NewParseError(category string) *ParseError {
	return &ParseError{Category: category}
}

// ConfigError 表示启动配置错误，错误消息不得包含主密钥内容。
type ConfigError struct {
	Message string
}

func (e *ConfigError) Error() string {
	return e.Message
}

func NewConfigError(message string) *ConfigError {
	return &ConfigError{Message: message}
}
