package command

import (
	"racal-server-go/internal/config"
	"racal-server-go/internal/protocol"
)

// 主密钥类型码。
const (
	keyZMK = "000"
	keyZPK = "001"
	keyTMK = "002"
	keyTAK = "003"
	keyZAK = "008"
	keyZEK = "00A"
)

// Handler 处理一条指令，只返回业务结果或业务错误；状态码由分发器统一补齐。
type Handler func(*protocol.Request, *Trace) ([]byte, error)

// Deps 是指令所需的外部能力：主密钥查找与新密钥生成。
type Deps struct {
	Keys   config.MasterKeyProvider
	Random config.KeySource
}

// Create 按命令码注册 17 个命令，NC / NO 共用同一个实现。
func Create(keys config.MasterKeyProvider, random config.KeySource) map[string]Handler {
	deps := &Deps{Keys: keys, Random: random}
	handshake := func(*protocol.Request, *Trace) ([]byte, error) { return []byte{}, nil }

	return map[string]Handler{
		"NC": handshake,
		"NO": handshake,
		"A0": generateDESKey(deps),
		"A6": importKeyUnderZMK(deps),
		"A8": exportKeyUnderZMK(deps),
		"IA": generateZPK(deps),
		"FI": generateZEKZAK(deps),
		"HC": generateTMKTPKPVK(deps),
		"HA": generateTAK(deps),
		"CA": translateTPKToZPKPIN(deps),
		"CC": translateDESPIN(deps),
		"MS": generateDESMAC(deps),
		"M6": generateMAC(deps),
		"M8": verifyMAC(deps),
		"E0": cryptDataDES(deps),
		"M0": encryptDataBlock(deps),
		"M2": decryptDataBlock(deps),
	}
}
