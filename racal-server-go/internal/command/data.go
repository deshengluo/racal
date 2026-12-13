package command

import (
	"fmt"

	"racal-server-go/internal/protocol"
)

// cryptDataDES 实现 E0：DES/3DES ECB 数据加解密（仅用 ZEK）。
func cryptDataDES(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		if err := reader.Expect('0', "reserved flag"); err != nil {
			return nil, err
		}
		direction, err := reader.ModeEnabled("encryption direction")
		if err != nil {
			return nil, err
		}
		if err := reader.Expect('1', "reserved flag"); err != nil {
			return nil, err
		}
		if err := reader.Expect('0', "key type (ZEK only)"); err != nil {
			return nil, err
		}

		_, keyCipher, err := readTypedKeyCipher(reader, "ZEK cipher")
		if err != nil {
			return nil, err
		}
		inputEncoding, err := reader.ModeEnabled("input encoding")
		if err != nil {
			return nil, err
		}
		outputEncoding, err := reader.ModeEnabled("output encoding")
		if err != nil {
			return nil, err
		}
		paddingMode, err := reader.ModeEnabled("padding mode")
		if err != nil {
			return nil, err
		}
		fillText, err := reader.Text(4, "fill content")
		if err != nil {
			return nil, err
		}
		fillMarker, err := reader.ModeEnabled("fill length marker")
		if err != nil {
			return nil, err
		}
		dataLength, err := reader.LengthHex(3, "data length")
		if err != nil {
			return nil, err
		}
		data, err := reader.Data(dataLength, inputEncoding, "data")
		if err != nil {
			return nil, err
		}
		if len(data) != dataLength {
			return nil, protocol.NewCommandError("data length does not match the declared length")
		}
		if err := requireNoTrailing(reader, "E0"); err != nil {
			return nil, err
		}

		zekLMK, err := deps.Keys.KeyByType(keyZEK)
		if err != nil {
			return nil, err
		}
		key, err := trace.TripleDESDecrypt(zekLMK, keyCipher)
		if err != nil {
			return nil, err
		}

		var result []byte
		if direction {
			result, err = decryptDES(trace, key, data, fillMarker)
		} else {
			result, err = encryptDES(trace, key, data, dataLength, paddingMode, fillText, fillMarker)
		}
		if err != nil {
			return nil, err
		}
		directionLabel := "encrypt"
		if direction {
			directionLabel = "decrypt"
		}
		paddingLabel := "off"
		if paddingMode {
			paddingLabel = "on"
		}
		trace.debugf("racal.data",
			"racal data command=E0 direction=%s key_type=ZEK input_length=%d output_length=%d padding=%s",
			directionLabel, len(data), len(result), paddingLabel)

		outputFlag := byte('0')
		if outputEncoding {
			outputFlag = '1'
		}
		length := fmt.Sprintf("%03x", len(result))
		encoded := result
		if outputEncoding {
			encoded = protocol.HexOf(result)
		}
		return protocol.Join([]byte{outputFlag}, []byte(length), encoded), nil
	}
}

func encryptDES(trace *Trace, key, data []byte, dataLength int, forcePadding bool, fillText string, appendPaddingSize bool) ([]byte, error) {
	payload := append([]byte(nil), data...)
	paddingSize := 0
	if dataLength%8 != 0 || forcePadding {
		paddingSize = 8 - dataLength%8
		fillBytes, err := protocol.DecodeHex(fillText, "fill content")
		if err != nil {
			return nil, err
		}
		if len(fillBytes) < 2 {
			return nil, protocol.NewCommandError("fill content must contain 2 bytes")
		}
		payload = append(payload, fillBytes[0])
		for i := 1; i < paddingSize; i++ {
			payload = append(payload, fillBytes[1])
		}
	}

	encrypted, err := trace.DESCrypt(key, payload, true)
	if err != nil {
		return nil, err
	}
	if appendPaddingSize && paddingSize > 0 {
		encrypted = append(encrypted, byte(paddingSize))
	}
	return encrypted, nil
}

func decryptDES(trace *Trace, key, data []byte, hasPaddingSize bool) ([]byte, error) {
	payload := data
	fillSize := 0
	if hasPaddingSize {
		if len(payload) == 0 {
			return nil, protocol.NewCommandError("padding marker requires a trailing length byte")
		}
		fillSize = int(payload[len(payload)-1])
		payload = payload[:len(payload)-1]
	}

	decrypted, err := trace.DESCrypt(key, payload, false)
	if err != nil {
		return nil, err
	}
	if fillSize > len(decrypted) {
		return nil, protocol.NewCommandError("fill length exceeds decrypted data")
	}
	return append([]byte(nil), decrypted[:len(decrypted)-fillSize]...), nil
}

func handleBlockCrypt(request *protocol.Request, deps *Deps, encrypt bool, cmdName string, trace *Trace) ([]byte, error) {
	reader := protocol.NewFieldReader(request.Body)
	modeFlag, err := reader.Text(2, "mode flag")
	if err != nil {
		return nil, err
	}
	if modeFlag != "00" && modeFlag != "01" {
		return nil, protocol.NewCommandError("mode flag must be '00' (ECB) or '01' (CBC)")
	}
	isCBC := modeFlag == "01"
	inputHex, err := reader.ModeEnabled("input format flag")
	if err != nil {
		return nil, err
	}
	outputHex, err := reader.ModeEnabled("output format flag")
	if err != nil {
		return nil, err
	}
	keyType, err := reader.Text(3, "key type")
	if err != nil {
		return nil, err
	}
	if keyType != keyZEK {
		return nil, protocol.NewCommandError("data block command only permits ZEK ('00A')")
	}
	_, keyCipher, err := readTypedKeyCipher(reader, "ZEK cipher")
	if err != nil {
		return nil, err
	}
	var iv []byte
	if isCBC {
		iv, err = reader.HexBytes(16, "IV")
		if err != nil {
			return nil, err
		}
	}
	msgLen, err := reader.LengthHex(4, "message length")
	if err != nil {
		return nil, err
	}
	data, err := reader.Data(msgLen, inputHex, "message")
	if err != nil {
		return nil, err
	}
	if err := requireNoTrailing(reader, cmdName); err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data)%8 != 0 {
		return nil, protocol.NewCommandError("data block length must be a positive multiple of 8")
	}

	zekLMK, err := deps.Keys.KeyByType(keyZEK)
	if err != nil {
		return nil, err
	}
	key, err := trace.TripleDESDecrypt(zekLMK, keyCipher)
	if err != nil {
		return nil, err
	}

	var outData []byte
	var outIV []byte
	if isCBC {
		outData, outIV, err = trace.DESCryptCBC(key, iv, data, encrypt)
	} else {
		outData, err = trace.DESCrypt(key, data, encrypt)
	}
	if err != nil {
		return nil, err
	}
	modeLabel := "ECB"
	if isCBC {
		modeLabel = "CBC"
	}
	directionLabel := "decrypt"
	if encrypt {
		directionLabel = "encrypt"
	}
	trace.debugf("racal.data",
		"racal data command=%s mode=%s direction=%s key_type=ZEK input_length=%d output_length=%d",
		cmdName, modeLabel, directionLabel, len(data), len(outData))

	lenHex := []byte(fmt.Sprintf("%04x", len(outData)))
	encoded := outData
	if outputHex {
		encoded = protocol.HexOf(outData)
	}
	if isCBC {
		return protocol.Join(protocol.HexOf(outIV), lenHex, encoded), nil
	}
	return protocol.Join(lenHex, encoded), nil
}

func encryptDataBlock(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		return handleBlockCrypt(request, deps, true, "M0", trace)
	}
}

func decryptDataBlock(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		return handleBlockCrypt(request, deps, false, "M2", trace)
	}
}
