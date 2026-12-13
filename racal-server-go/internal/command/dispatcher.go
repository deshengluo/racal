package command

import (
	"fmt"
	"strings"

	"racal-server-go/internal/logging"
	"racal-server-go/internal/protocol"
)

// Dispatcher 是请求 payload 到响应 payload 的唯一入口。
//
// 无法拆解请求或响应超长时返回 ParseError，由传输层关闭连接；
// 未知指令、字段错误和算法错误统一返回状态码 "15" 并保持连接。
type Dispatcher struct {
	headLength int
	commands   map[string]Handler
	logger     *logging.Logger
}

func NewDispatcher(headLength int, commands map[string]Handler, logger *logging.Logger) (*Dispatcher, error) {
	if headLength < 0 {
		return nil, fmt.Errorf("headLength must be nonnegative")
	}
	return &Dispatcher{headLength: headLength, commands: commands, logger: logger}, nil
}

func (d *Dispatcher) HeadLength() int {
	return d.headLength
}

// Dispatch 返回不含两字节帧长度的响应 payload。
func (d *Dispatcher) Dispatch(payload []byte, connectionID, requestID, thread string) ([]byte, *protocol.ParseError) {
	debugEnabled := d.logger != nil && d.logger.DebugEnabled()
	safeCode := ""
	if debugEnabled {
		safeCode = protocol.SafeCode(payload, d.headLength)
	}

	request, err := protocol.ParseRequest(payload, d.headLength)
	if err != nil {
		category := "parse-error"
		if parseError, ok := err.(*protocol.ParseError); ok {
			category = parseError.Category
		}
		if debugEnabled {
			d.logger.Debug(requestID, thread, "racal.protocol",
				fmt.Sprintf("racal request connection=%s code=%s length=%d outcome=close category=%s %s",
					connectionID, safeCode, len(payload), category, protocol.FormatDataField(payload)))
		}
		return nil, protocol.NewParseError(category)
	}
	if debugEnabled {
		d.logger.Debug(requestID, thread, "racal.protocol",
			fmt.Sprintf("racal request connection=%s code=%s length=%d %s",
				connectionID, safeCode, len(payload), protocol.FormatDataField(payload)))
	}
	trace := newTrace(d.logger, requestID, thread)

	result, errorCategory := d.handle(request, trace)
	response := protocol.BuildResponse(request, result, errorCategory != "")
	if len(response) > protocol.MaxPayloadLength {
		if debugEnabled {
			d.logger.Debug(requestID, thread, "racal.protocol",
				fmt.Sprintf("racal request connection=%s code=%s length=%d outcome=close category=response-too-long",
					connectionID, safeCode, len(payload)))
		}
		return nil, protocol.NewParseError("response-too-long")
	}

	if debugEnabled {
		respCode := protocol.SafeBytes(request.ResponseCode[:])
		responseField := protocol.FormatDataField(response)
		if errorCategory != "" {
			d.logger.Debug(requestID, thread, "racal.protocol",
				fmt.Sprintf("racal response connection=%s code=%s status=%s outcome=error category=%s length=%d %s",
					connectionID, respCode, protocol.StatusError, errorCategory, len(response), responseField))
		} else {
			d.logger.Debug(requestID, thread, "racal.protocol",
				fmt.Sprintf("racal response connection=%s code=%s status=%s outcome=ok length=%d %s",
					connectionID, respCode, protocol.StatusOK, len(response), responseField))
		}
	}
	return response, nil
}

func (d *Dispatcher) handle(request *protocol.Request, trace *Trace) (result []byte, errorCategory string) {
	handler, ok := d.commands[request.CodeText()]
	if !ok {
		return nil, "unsupported-command"
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			result = nil
			errorCategory = "panic"
		}
	}()
	result, err := handler(request, trace)
	if err != nil {
		return nil, classify(err)
	}
	return result, ""
}

func classify(err error) string {
	if commandErr, ok := err.(*protocol.CommandError); ok {
		if strings.HasPrefix(commandErr.Message, "field ") {
			return "field-or-algorithm"
		}
		return "command-error"
	}
	// 密码运算和内部错误在 Java 侧也由 RuntimeException 捕获并返回 15。
	return "command-error"
}
