package command

import (
	"racal-server-go/internal/crypto"
	"racal-server-go/internal/protocol"
)

func padZeroTo8(data []byte, allowEmptyAs8Bytes bool) []byte {
	if len(data) == 0 {
		if allowEmptyAs8Bytes {
			return make([]byte, 8)
		}
		return []byte{}
	}
	rem := len(data) % 8
	if rem == 0 {
		return data
	}
	padded := make([]byte, len(data)+(8-rem))
	copy(padded, data)
	return padded
}

func padISOMethod2(data []byte) []byte {
	total := len(data) + 1
	rem := total % 8
	paddedLen := total
	if rem != 0 {
		paddedLen += 8 - rem
	}
	padded := make([]byte, paddedLen)
	copy(padded, data)
	padded[len(data)] = 0x80
	return padded
}

func computeStandardMAC(modeFlag, macAlg, paddingMethod byte, key, iv, message []byte, trace *Trace) ([]byte, error) {
	if (modeFlag == '1' || modeFlag == '2') && paddingMethod != '0' {
		return nil, protocol.NewCommandError("intermediate MAC blocks must use padding method '0'")
	}
	if macAlg == '3' && len(key) != 16 {
		return nil, protocol.NewCommandError("MAC algorithm '3' requires a double-length key")
	}

	var padded []byte
	switch paddingMethod {
	case '0':
		if len(message) == 0 || len(message)%8 != 0 {
			return nil, protocol.NewCommandError("MAC message length must be a positive multiple of 8")
		}
		padded = message
	case '1':
		padded = padZeroTo8(message, true)
	case '2':
		padded = padISOMethod2(message)
	default:
		return nil, protocol.NewCommandError("unsupported MAC padding method")
	}

	switch macAlg {
	case '1':
		if len(key) == 8 {
			return trace.DESCBCMACWithIV(key, iv, padded)
		}
		return trace.TripleDESCBCMACWithIV(key, iv, padded)
	case '3':
		k1 := key[:8]
		k2 := key[8:16]
		state, err := trace.DESCBCMACWithIV(k1, iv, padded)
		if err != nil {
			return nil, err
		}
		if modeFlag == '0' || modeFlag == '3' {
			intermediate, err := trace.DESDecrypt(k2, state)
			if err != nil {
				return nil, err
			}
			state, err = trace.DESEncrypt(k1, intermediate)
			if err != nil {
				return nil, err
			}
		}
		return state, nil
	default:
		return nil, protocol.NewCommandError("unsupported MAC algorithm")
	}
}

// generateDESMAC 实现 MS：单倍长 DES CBC-MAC / 双倍长 ANSI X9.19 Retail MAC。
func generateDESMAC(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		blockNum, err := reader.ReadOne("message block number")
		if err != nil {
			return nil, err
		}
		if blockNum < '0' || blockNum > '3' {
			return nil, protocol.NewCommandError("message block number must be '0', '1', '2', or '3'")
		}
		masterType, err := reader.ModeEnabled("master key type")
		if err != nil {
			return nil, err
		}
		keyLength, err := reader.ModeEnabled("working key length")
		if err != nil {
			return nil, err
		}
		dataEncoding, err := reader.ModeEnabled("input encoding")
		if err != nil {
			return nil, err
		}

		var keyCipher []byte
		if keyLength {
			first, err := reader.Peek()
			if err != nil {
				return nil, err
			}
			if isDoubleScheme(first) {
				if _, err := reader.ReadOne("working key scheme"); err != nil {
					return nil, err
				}
			}
			keyCipher, err = reader.HexBytes(doubleKeyHexChars, "double-length working key cipher")
			if err != nil {
				return nil, err
			}
		} else {
			keyCipher, err = reader.HexBytes(singleKeyHexChars, "single-length working key cipher")
			if err != nil {
				return nil, err
			}
		}

		iv := make([]byte, 8)
		if blockNum == '2' || blockNum == '3' {
			iv, err = reader.HexBytes(16, "IV")
			if err != nil {
				return nil, err
			}
		}

		dataLength, err := reader.LengthHex(4, "data length")
		if err != nil {
			return nil, err
		}
		data, err := reader.Data(dataLength, dataEncoding, "MAC data")
		if err != nil {
			return nil, err
		}
		if err := requireNoTrailing(reader, "MS"); err != nil {
			return nil, err
		}

		var padded []byte
		switch blockNum {
		case '1', '2':
			if len(data) == 0 || len(data)%8 != 0 {
				return nil, protocol.NewCommandError("MAC block length must be a positive multiple of 8")
			}
			padded = data
		default:
			if len(data) == 0 {
				return nil, protocol.NewCommandError("MAC data cannot be empty")
			}
			padded = padZeroTo8(data, false)
		}

		code := keyTAK
		if masterType {
			code = keyZAK
		}
		master, err := deps.Keys.KeyByType(code)
		if err != nil {
			return nil, err
		}
		key, err := trace.TripleDESDecrypt(master, keyCipher)
		if err != nil {
			return nil, err
		}
		if keyLength && len(key) < 16 {
			return nil, protocol.NewCommandError("double-length MAC requires a 16-byte working key")
		}

		var mac []byte
		if keyLength {
			k1 := key[:8]
			k2 := key[8:16]
			mac, err = trace.DESCBCMACWithIV(k1, iv, padded)
			if err != nil {
				return nil, err
			}
			if blockNum == '0' || blockNum == '3' {
				intermediate, err := trace.DESDecrypt(k2, mac)
				if err != nil {
					return nil, err
				}
				mac, err = trace.DESEncrypt(k1, intermediate)
				if err != nil {
					return nil, err
				}
			}
		} else {
			mac, err = trace.DESCBCMACWithIV(key, iv, padded)
			if err != nil {
				return nil, err
			}
		}
		alg := "DES-CBC-MAC"
		if keyLength {
			alg = "ANSI-X9.19"
		}
		masterLabel := "TAK"
		if masterType {
			masterLabel = "ZAK"
		}
		keyLengthLabel := "single"
		if keyLength {
			keyLengthLabel = "double"
		}
		trace.debugf("racal.mac",
			"racal mac command=MS block=%c master_type=%s key_length=%s alg=%s input_length=%d mac_hex=%s",
			blockNum, masterLabel, keyLengthLabel, alg, len(padded), protocol.EncodeUpper(mac))
		return protocol.UpperHexOf(mac), nil
	}
}

// generateMAC 实现 M6：通用标准 MAC 生成。
func generateMAC(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		modeFlag, err := reader.ReadOne("mode flag")
		if err != nil {
			return nil, err
		}
		if modeFlag < '0' || modeFlag > '3' {
			return nil, protocol.NewCommandError("mode flag must be '0', '1', '2', or '3'")
		}
		inputHex, err := reader.ModeEnabled("input format flag")
		if err != nil {
			return nil, err
		}
		halfMAC, err := reader.ModeEnabled("MAC size")
		if err != nil {
			return nil, err
		}
		macAlg, err := reader.ReadOne("MAC algorithm")
		if err != nil {
			return nil, err
		}
		paddingMethod, err := reader.ReadOne("padding method")
		if err != nil {
			return nil, err
		}
		keyType, err := reader.Text(3, "key type")
		if err != nil {
			return nil, err
		}
		if keyType != keyTAK && keyType != keyZAK {
			return nil, protocol.NewCommandError("MAC key type must be '003' or '008'")
		}
		_, keyCipher, err := readTypedKeyCipher(reader, "MAC key cipher")
		if err != nil {
			return nil, err
		}
		iv := make([]byte, 8)
		if modeFlag == '2' || modeFlag == '3' {
			iv, err = reader.HexBytes(16, "IV")
			if err != nil {
				return nil, err
			}
		}
		msgLen, err := reader.LengthHex(4, "message length")
		if err != nil {
			return nil, err
		}
		msg, err := reader.Data(msgLen, inputHex, "message")
		if err != nil {
			return nil, err
		}
		if err := requireNoTrailing(reader, "M6"); err != nil {
			return nil, err
		}

		master, err := deps.Keys.KeyByType(keyType)
		if err != nil {
			return nil, err
		}
		key, err := trace.TripleDESDecrypt(master, keyCipher)
		if err != nil {
			return nil, err
		}
		fullMAC, err := computeStandardMAC(modeFlag, macAlg, paddingMethod, key, iv, msg, trace)
		if err != nil {
			return nil, err
		}
		alg := "DES-CBC-MAC"
		if macAlg == '3' {
			alg = "ANSI-X9.19"
		}
		trace.debugf("racal.mac",
			"racal mac command=M6 mode=%c alg=%s padding=%c key_type=%s input_length=%d mac_hex=%s",
			modeFlag, alg, paddingMethod, keyType, len(msg), protocol.EncodeUpper(fullMAC))
		if modeFlag == '1' || modeFlag == '2' {
			return protocol.UpperHexOf(fullMAC), nil
		}
		outSize := 8
		if halfMAC {
			outSize = 4
		}
		return protocol.UpperHexOf(fullMAC[:outSize]), nil
	}
}

// verifyMAC 实现 M8：通用标准 MAC 校验。
func verifyMAC(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		modeFlag, err := reader.ReadOne("mode flag")
		if err != nil {
			return nil, err
		}
		if modeFlag != '0' && modeFlag != '3' {
			return nil, protocol.NewCommandError("M8 verify MAC mode flag must be '0' or '3'")
		}
		inputHex, err := reader.ModeEnabled("input format flag")
		if err != nil {
			return nil, err
		}
		halfMAC, err := reader.ModeEnabled("MAC size")
		if err != nil {
			return nil, err
		}
		macAlg, err := reader.ReadOne("MAC algorithm")
		if err != nil {
			return nil, err
		}
		paddingMethod, err := reader.ReadOne("padding method")
		if err != nil {
			return nil, err
		}
		keyType, err := reader.Text(3, "key type")
		if err != nil {
			return nil, err
		}
		if keyType != keyTAK && keyType != keyZAK {
			return nil, protocol.NewCommandError("MAC key type must be '003' or '008'")
		}
		_, keyCipher, err := readTypedKeyCipher(reader, "MAC key cipher")
		if err != nil {
			return nil, err
		}
		iv := make([]byte, 8)
		if modeFlag == '3' {
			iv, err = reader.HexBytes(16, "IV")
			if err != nil {
				return nil, err
			}
		}
		msgLen, err := reader.LengthHex(4, "message length")
		if err != nil {
			return nil, err
		}
		msg, err := reader.Data(msgLen, inputHex, "message")
		if err != nil {
			return nil, err
		}
		macBytes := 8
		if halfMAC {
			macBytes = 4
		}
		expectedMAC, err := reader.HexBytes(macBytes*2, "MAC")
		if err != nil {
			return nil, err
		}
		if err := requireNoTrailing(reader, "M8"); err != nil {
			return nil, err
		}

		master, err := deps.Keys.KeyByType(keyType)
		if err != nil {
			return nil, err
		}
		key, err := trace.TripleDESDecrypt(master, keyCipher)
		if err != nil {
			return nil, err
		}
		fullMAC, err := computeStandardMAC(modeFlag, macAlg, paddingMethod, key, iv, msg, trace)
		if err != nil {
			return nil, err
		}
		matches := crypto.ConstantTimeEquals(fullMAC[:macBytes], expectedMAC)
		alg := "DES-CBC-MAC"
		if macAlg == '3' {
			alg = "ANSI-X9.19"
		}
		result := "fail"
		if matches {
			result = "ok"
		}
		trace.debugf("racal.mac",
			"racal mac command=M8 mode=%c alg=%s padding=%c key_type=%s input_length=%d mac_hex=%s expected_hex=%s result=%s",
			modeFlag, alg, paddingMethod, keyType, len(msg),
			protocol.EncodeUpper(fullMAC[:macBytes]), protocol.EncodeUpper(expectedMAC), result)
		if !matches {
			return nil, protocol.NewCommandError("MAC verification failed")
		}
		return []byte{}, nil
	}
}
