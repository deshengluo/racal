package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"racal-server-go/internal/protocol"
)

// 必配主密钥类型。请求使用其他类型时返回状态 15。
var RequiredMasterKeyTypes = []string{"000", "001", "002", "003", "008", "00A"}

const masterKeyHexLength = 32

// MasterKeyProvider 按报文中的 3 字符类型码提供 16 字节主密钥副本。
type MasterKeyProvider interface {
	KeyByType(keyType string) ([]byte, error)
}

// KeySource 提供新密钥生成所需的随机字节；测试可注入确定性序列。
type KeySource interface {
	Bytes(size int) ([]byte, error)
}

// ConfiguredMasterKeyProvider 在启动时校验六个主密钥，请求处理期间按类型查表。
type ConfiguredMasterKeyProvider struct {
	keys map[string][]byte
}

// NewConfiguredMasterKeyProvider 校验并加载六个必配主密钥。
// 配置中其他类型会被忽略，与 Java 实现一致。
func NewConfiguredMasterKeyProvider(configured map[string]string) (*ConfiguredMasterKeyProvider, error) {
	loaded := make(map[string][]byte, len(RequiredMasterKeyTypes))
	for _, keyType := range RequiredMasterKeyTypes {
		value, ok := lookupKeyValue(configured, keyType)
		if !ok || len(value) != masterKeyHexLength {
			return nil, protocol.NewConfigError(fmt.Sprintf(
				"master-keys.%s must be exactly %d hex characters", keyType, masterKeyHexLength))
		}
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != 16 {
			return nil, protocol.NewConfigError(fmt.Sprintf(
				"master-keys.%s must contain only hexadecimal characters", keyType))
		}
		loaded[keyType] = decoded
	}
	return &ConfiguredMasterKeyProvider{keys: loaded}, nil
}

// lookupKeyValue 先按原样查，再按大写查，兼容 "00a" 这类配置键。
func lookupKeyValue(configured map[string]string, keyType string) (string, bool) {
	if value, ok := configured[keyType]; ok {
		return value, true
	}
	value, ok := configured[strings.ToUpper(keyType)]
	return value, ok
}

// KeyByType 返回主密钥副本；类型不受支持时返回业务错误。
func (p *ConfiguredMasterKeyProvider) KeyByType(keyType string) ([]byte, error) {
	key, ok := p.keys[keyType]
	if !ok {
		return nil, protocol.NewCommandError("unsupported master key type")
	}
	return append([]byte(nil), key...), nil
}

// SecureRandomKeySource 使用操作系统安全随机源生成新密钥。
type SecureRandomKeySource struct{}

func (SecureRandomKeySource) Bytes(size int) ([]byte, error) {
	if size < 0 {
		return nil, fmt.Errorf("size must be nonnegative")
	}
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return nil, err
	}
	return value, nil
}

// DeterministicKeySource 按 Java 测试夹具的规则生成可复现密钥：
// 第 n 个字节为 (n*73+41) mod 256。
type DeterministicKeySource struct {
	n int
}

func (s *DeterministicKeySource) Bytes(size int) ([]byte, error) {
	if size < 0 {
		return nil, fmt.Errorf("size must be nonnegative")
	}
	value := make([]byte, size)
	for i := range value {
		value[i] = byte((s.n*73 + 41) % 256)
		s.n++
	}
	return value, nil
}
