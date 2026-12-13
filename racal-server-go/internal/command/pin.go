package command

import (
	"fmt"

	"racal-server-go/internal/protocol"
)

const (
	formatISO0 = "01"
	formatISO1 = "05"
)

func parseDecimalPANBlock(panText string) ([8]byte, error) {
	var block [8]byte
	if len(panText) != 12 {
		return block, protocol.NewCommandError("account number must be 12 digits")
	}
	for i := 0; i < len(panText); i++ {
		if panText[i] < '0' || panText[i] > '9' {
			return block, protocol.NewCommandError("account number must contain only decimal digits")
		}
	}
	decoded, err := protocol.DecodeHex("0000"+panText, "PAN block")
	if err != nil {
		return block, err
	}
	copy(block[:], decoded)
	return block, nil
}

func parseMaxPINLength(text string) (int, error) {
	if len(text) != 2 || text[0] < '0' || text[0] > '9' || text[1] < '0' || text[1] > '9' {
		return 0, protocol.NewCommandError("maximum PIN length must be 2 digits")
	}
	value := int(text[0]-'0')*10 + int(text[1]-'0')
	if value < 4 || value > 12 {
		return 0, protocol.NewCommandError("maximum PIN length must be between 04 and 12")
	}
	return value, nil
}

func requirePINFormat(format, field string) (string, error) {
	if format != formatISO0 && format != formatISO1 {
		return "", protocol.NewCommandError("unsupported " + field + ": expected '01' or '05'")
	}
	return format, nil
}

func getNibble(block []byte, index int) byte {
	b := block[index/2]
	if index%2 == 0 {
		return b >> 4
	}
	return b & 0x0F
}

func setNibble(block []byte, index int, value byte) {
	byteIndex := index / 2
	if index%2 == 0 {
		block[byteIndex] = (block[byteIndex] & 0x0F) | ((value & 0x0F) << 4)
	} else {
		block[byteIndex] = (block[byteIndex] & 0xF0) | (value & 0x0F)
	}
}

func extractAndValidatePIN(clearBlock []byte, format string, maxPINLen int, panBlock [8]byte) ([]byte, error) {
	unmasked := make([]byte, 8)
	var expectedFormat byte
	var requirePadF bool
	if format == formatISO0 {
		for i := 0; i < 8; i++ {
			unmasked[i] = clearBlock[i] ^ panBlock[i]
		}
		expectedFormat = 0
		requirePadF = true
	} else {
		copy(unmasked, clearBlock)
		expectedFormat = 1
		requirePadF = false
	}

	if getNibble(unmasked, 0) != expectedFormat {
		return nil, protocol.NewCommandError("source PIN block format nibble mismatch")
	}
	pinLen := int(getNibble(unmasked, 1))
	if pinLen < 4 || pinLen > maxPINLen || pinLen > 12 {
		return nil, protocol.NewCommandError("PIN length is out of allowed range")
	}

	digits := make([]byte, pinLen)
	for i := 0; i < pinLen; i++ {
		digit := getNibble(unmasked, 2+i)
		if digit > 9 {
			return nil, protocol.NewCommandError("source PIN block contains non-BCD PIN digit")
		}
		digits[i] = digit
	}
	if requirePadF {
		for i := 2 + pinLen; i < 16; i++ {
			if getNibble(unmasked, i) != 0x0F {
				return nil, protocol.NewCommandError("source ISO-0 PIN block has invalid padding")
			}
		}
	}
	return digits, nil
}

func buildPINBlock(digits []byte, format string, panBlock [8]byte, deps *Deps) ([]byte, error) {
	block := make([]byte, 8)
	if format == formatISO0 {
		setNibble(block, 0, 0)
		setNibble(block, 1, byte(len(digits)))
		for i, digit := range digits {
			setNibble(block, 2+i, digit)
		}
		for i := 2 + len(digits); i < 16; i++ {
			setNibble(block, i, 0x0F)
		}
		for i := 0; i < 8; i++ {
			block[i] ^= panBlock[i]
		}
	} else {
		random, err := deps.Random.Bytes(8)
		if err != nil {
			return nil, err
		}
		setNibble(block, 0, 1)
		setNibble(block, 1, byte(len(digits)))
		for i, digit := range digits {
			setNibble(block, 2+i, digit)
		}
		for i := 2 + len(digits); i < 16; i++ {
			setNibble(block, i, getNibble(random, i))
		}
	}
	return block, nil
}

func translateISOPIN(request *protocol.Request, deps *Deps, sourceLMKType, cmdName string, trace *Trace) ([]byte, error) {
	reader := protocol.NewFieldReader(request.Body)
	_, sourceCipher, err := readTypedKeyCipher(reader, "source key cipher")
	if err != nil {
		return nil, err
	}
	_, targetCipher, err := readTypedKeyCipher(reader, "destination ZPK cipher")
	if err != nil {
		return nil, err
	}
	maxPINText, err := reader.Text(2, "maximum PIN length")
	if err != nil {
		return nil, err
	}
	maxPINLen, err := parseMaxPINLength(maxPINText)
	if err != nil {
		return nil, err
	}
	blockCipher, err := reader.HexBytes(2*8, "source PIN block")
	if err != nil {
		return nil, err
	}
	srcFmtRaw, err := reader.Text(2, "source PIN block format")
	if err != nil {
		return nil, err
	}
	sourceFormat, err := requirePINFormat(srcFmtRaw, "source PIN block format")
	if err != nil {
		return nil, err
	}
	dstFmtRaw, err := reader.Text(2, "destination PIN block format")
	if err != nil {
		return nil, err
	}
	targetFormat, err := requirePINFormat(dstFmtRaw, "destination PIN block format")
	if err != nil {
		return nil, err
	}
	panText, err := reader.Text(12, "account number")
	if err != nil {
		return nil, err
	}
	panBlock, err := parseDecimalPANBlock(panText)
	if err != nil {
		return nil, err
	}
	if err := requireNoTrailing(reader, cmdName); err != nil {
		return nil, err
	}

	sourceLMK, err := deps.Keys.KeyByType(sourceLMKType)
	if err != nil {
		return nil, err
	}
	zpkLMK, err := deps.Keys.KeyByType(keyZPK)
	if err != nil {
		return nil, err
	}
	sourceKey, err := trace.TripleDESDecrypt(sourceLMK, sourceCipher)
	if err != nil {
		return nil, err
	}
	targetKey, err := trace.TripleDESDecrypt(zpkLMK, targetCipher)
	if err != nil {
		return nil, err
	}

	clearBlock, err := trace.DESCrypt(sourceKey, blockCipher, false)
	if err != nil {
		return nil, err
	}
	digits, err := extractAndValidatePIN(clearBlock, sourceFormat, maxPINLen, panBlock)
	if err != nil {
		return nil, err
	}
	outClear, err := buildPINBlock(digits, targetFormat, panBlock, deps)
	if err != nil {
		return nil, err
	}
	newBlock, err := trace.DESCrypt(targetKey, outClear, true)
	if err != nil {
		return nil, err
	}
	trace.debugf("racal.pin",
		"racal pin command=%s source_lmk=%s target_lmk=%s source_format=%s target_format=%s pin_length=%d source_key_hex=%s target_key_hex=%s",
		cmdName, sourceLMKType, keyZPK, sourceFormat, targetFormat, len(digits),
		protocol.EncodeLower(sourceKey), protocol.EncodeLower(targetKey))
	pinLenASCII := []byte(fmt.Sprintf("%02d", len(digits)))
	return protocol.Join(pinLenASCII, protocol.HexOf(newBlock), []byte(targetFormat)), nil
}

// translateTPKToZPKPIN 实现 CA：DES/3DES PIN Block 从源 TPK（002）转加密到目标 ZPK（001）。
func translateTPKToZPKPIN(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		return translateISOPIN(request, deps, keyTMK, "CA", trace)
	}
}

// translateDESPIN 实现 CC：DES/3DES PIN Block 从源 ZPK（001）转到目标 ZPK（001）。
func translateDESPIN(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		return translateISOPIN(request, deps, keyZPK, "CC", trace)
	}
}
