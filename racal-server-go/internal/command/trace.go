package command

import (
	"fmt"
	"strings"

	"racal-server-go/internal/crypto"
	"racal-server-go/internal/logging"
	"racal-server-go/internal/protocol"
)

// Trace 绑定一条请求的日志上下文，并向指令层提供带算法细节的密码轨迹。
// DEBUG 会输出工作密钥、明文与密文，仅用于隔离联调。
type Trace struct {
	logger    *logging.Logger
	requestID string
	thread    string
}

func newTrace(logger *logging.Logger, requestID, thread string) *Trace {
	return &Trace{logger: logger, requestID: requestID, thread: thread}
}

// Debug 输出一条与当前请求关联的 DEBUG 日志。
func (t *Trace) Debug(loggerName, message string) {
	if t == nil || t.logger == nil || !t.logger.DebugEnabled() {
		return
	}
	t.logger.Debug(t.requestID, t.thread, loggerName, message)
}

func (t *Trace) debugf(loggerName, format string, args ...any) {
	if t == nil || t.logger == nil || !t.logger.DebugEnabled() {
		return
	}
	t.logger.Debug(t.requestID, t.thread, loggerName, fmt.Sprintf(format, args...))
}

func (t *Trace) cryptoTrace(alg, op string, key, iv, nextIV, input, output []byte) {
	if t == nil || t.logger == nil || !t.logger.Enabled(logging.LevelTrace) {
		return
	}
	var text strings.Builder
	fmt.Fprintf(&text, "racal crypto alg=%s op=%s key_hex=%s", alg, op, protocol.EncodeLower(key))
	if iv != nil {
		fmt.Fprintf(&text, " iv_hex=%s", protocol.EncodeLower(iv))
	}
	if nextIV != nil {
		fmt.Fprintf(&text, " next_iv_hex=%s", protocol.EncodeLower(nextIV))
	}
	fmt.Fprintf(&text, " input_hex=%s output_hex=%s",
		protocol.EncodeLower(input), protocol.EncodeLower(output))
	t.logger.Trace(t.requestID, t.thread, "racal.crypto", text.String())
}

func (t *Trace) DESEncrypt(key, data []byte) ([]byte, error) {
	out, err := crypto.DESEncrypt(key, data)
	if err == nil {
		t.cryptoTrace("DES-ECB", "encrypt", key, nil, nil, data, out)
	}
	return out, err
}

func (t *Trace) DESDecrypt(key, data []byte) ([]byte, error) {
	out, err := crypto.DESDecrypt(key, data)
	if err == nil {
		t.cryptoTrace("DES-ECB", "decrypt", key, nil, nil, data, out)
	}
	return out, err
}

func (t *Trace) TripleDESEncrypt(key, data []byte) ([]byte, error) {
	out, err := crypto.TripleDESEncrypt(key, data)
	if err == nil {
		t.cryptoTrace("3DES-ECB", "encrypt", key, nil, nil, data, out)
	}
	return out, err
}

func (t *Trace) TripleDESDecrypt(key, data []byte) ([]byte, error) {
	out, err := crypto.TripleDESDecrypt(key, data)
	if err == nil {
		t.cryptoTrace("3DES-ECB", "decrypt", key, nil, nil, data, out)
	}
	return out, err
}

// DESCrypt 按密钥长度选择单 DES 或双长度 3DES。
func (t *Trace) DESCrypt(key, data []byte, encrypt bool) ([]byte, error) {
	out, err := crypto.DESCrypt(key, data, encrypt)
	if err != nil {
		return nil, err
	}
	alg := "DES-ECB"
	if len(key) != crypto.DESBlockSize {
		alg = "3DES-ECB"
	}
	op := "decrypt"
	if encrypt {
		op = "encrypt"
	}
	t.cryptoTrace(alg, op, key, nil, nil, data, out)
	return out, nil
}

func (t *Trace) DESCBCMACWithIV(key, iv, data []byte) ([]byte, error) {
	out, err := crypto.DESCBCMACWithIV(key, iv, data)
	if err == nil {
		t.cryptoTrace("DES-CBC-MAC", "mac", key, iv, nil, data, out)
	}
	return out, err
}

func (t *Trace) TripleDESCBCMACWithIV(key, iv, data []byte) ([]byte, error) {
	out, err := crypto.TripleDESCBCMACWithIV(key, iv, data)
	if err == nil {
		t.cryptoTrace("3DES-CBC-MAC", "mac", key, iv, nil, data, out)
	}
	return out, err
}

func (t *Trace) DESCryptCBC(key, iv, data []byte, encrypt bool) ([]byte, []byte, error) {
	out, nextIV, err := crypto.DESCryptCBC(key, iv, data, encrypt)
	if err != nil {
		return nil, nil, err
	}
	alg := "DES-CBC"
	if len(key) != crypto.DESBlockSize {
		alg = "3DES-CBC"
	}
	op := "decrypt"
	if encrypt {
		op = "encrypt"
	}
	t.cryptoTrace(alg, op, key, iv, nextIV, data, out)
	return out, nextIV, nil
}
