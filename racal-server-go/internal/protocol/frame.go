package protocol

import "encoding/binary"

const (
	// HeaderLength 是两字节大端长度前缀。
	HeaderLength = 2
	// MaxPayloadLength 是请求或响应负载的最大长度。
	MaxPayloadLength = 32767
	// CommandCodeSize 是两字节 ASCII 命令码。
	CommandCodeSize = 2
)

// EncodeFrame 给响应负载补上两字节大端长度。
func EncodeFrame(payload []byte) ([]byte, error) {
	if len(payload) > MaxPayloadLength {
		return nil, NewParseError("response-too-long")
	}
	frame := make([]byte, HeaderLength+len(payload))
	binary.BigEndian.PutUint16(frame[:HeaderLength], uint16(len(payload)))
	copy(frame[HeaderLength:], payload)
	return frame, nil
}

// DecodeLength 解析长度前缀；大于 32767 的长度会被拒绝。
func DecodeLength(header []byte) (int, error) {
	if len(header) != HeaderLength {
		return 0, NewParseError("invalid-length-header")
	}
	length := int(binary.BigEndian.Uint16(header))
	if length > MaxPayloadLength {
		return 0, NewParseError("invalid-frame-length")
	}
	return length, nil
}

// Request 是一条已解析的请求，Head 会原样回显到响应。
type Request struct {
	Code         [CommandCodeSize]byte
	ResponseCode [CommandCodeSize]byte
	Head         []byte
	Body         []byte
}

// CodeText 返回两字节命令码文本。
func (r *Request) CodeText() string {
	return string(r.Code[:])
}

// ParseRequest 拆分 [head][2 字节命令码][请求体]，并按 Racal 约定生成响应码：
// 第二字节加一，按字节回绕（NC -> ND）。
func ParseRequest(payload []byte, headLength int) (*Request, error) {
	if headLength < 0 {
		return nil, NewParseError("invalid-head-length")
	}
	if headLength > len(payload)-CommandCodeSize {
		return nil, NewParseError("payload-shorter-than-head-and-command")
	}

	minimum := headLength + CommandCodeSize
	request := &Request{
		Head: append([]byte(nil), payload[:headLength]...),
		Body: append([]byte(nil), payload[minimum:]...),
	}
	copy(request.Code[:], payload[headLength:minimum])
	request.ResponseCode[0] = request.Code[0]
	request.ResponseCode[1] = request.Code[1] + 1
	return request, nil
}

// 响应状态码：成功补 "00"，任何业务错误补 "15" 且不带结果。
const (
	StatusOK    = "00"
	StatusError = "15"
)

// BuildResponse 组装 [head][响应码][状态码][结果]。
func BuildResponse(request *Request, result []byte, isError bool) []byte {
	resultLength := len(result)
	if isError {
		resultLength = 0
	}
	response := make([]byte, len(request.Head)+4+resultLength)
	copy(response, request.Head)
	copy(response[len(request.Head):], request.ResponseCode[:])
	status := StatusOK
	if isError {
		status = StatusError
	}
	copy(response[len(request.Head)+2:], status)
	if !isError && resultLength != 0 {
		copy(response[len(request.Head)+4:], result)
	}
	return response
}
