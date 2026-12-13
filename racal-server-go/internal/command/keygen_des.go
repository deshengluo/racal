package command

import (
	"racal-server-go/internal/crypto"
	"racal-server-go/internal/protocol"
)

func generateAndWrapUnderParent(
	deps *Deps,
	command string,
	parentLMKType string,
	targetLMKType string,
	parentCipher []byte,
	suffix keySuffix,
	trace *Trace,
) ([]byte, error) {
	parentLMK, err := deps.Keys.KeyByType(parentLMKType)
	if err != nil {
		return nil, err
	}
	targetLMK, err := deps.Keys.KeyByType(targetLMKType)
	if err != nil {
		return nil, err
	}
	parentKey, err := trace.TripleDESDecrypt(parentLMK, parentCipher)
	if err != nil {
		return nil, err
	}

	key, err := deps.Random.Bytes(keySizeFor(suffix.lmkScheme))
	if err != nil {
		return nil, err
	}
	keyUnderParent, err := trace.DESCrypt(parentKey, key, true)
	if err != nil {
		return nil, err
	}
	keyUnderTargetLMK, err := trace.TripleDESEncrypt(targetLMK, key)
	if err != nil {
		return nil, err
	}
	kcv, err := crypto.CheckValue(key, suffix.kcvBytes)
	if err != nil {
		return nil, err
	}
	trace.debugf("racal.keygen",
		"racal keygen command=%s parent=%s target=%s scheme=%c key_length=%d key_hex=%s kcv_hex=%s",
		command, parentLMKType, targetLMKType, suffix.lmkScheme, len(key),
		protocol.EncodeLower(key), protocol.EncodeLower(kcv))

	return protocol.Join(
		schemePrefix(suffix.wrapScheme),
		protocol.HexOf(keyUnderParent),
		schemePrefix(suffix.lmkScheme),
		protocol.HexOf(keyUnderTargetLMK),
		protocol.HexOf(kcv),
	), nil
}

// generateDESKey 实现 A0：生成 DES/3DES 工作密钥。
func generateDESKey(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		withWrap, err := reader.ModeEnabled("whether to output ZMK/TMK cipher")
		if err != nil {
			return nil, err
		}
		keyType, err := reader.Text(3, "key type")
		if err != nil {
			return nil, err
		}
		targetLMK, err := deps.Keys.KeyByType(keyType)
		if err != nil {
			return nil, err
		}
		rawScheme, err := reader.ReadOne("key scheme (LMK)")
		if err != nil {
			return nil, err
		}
		lmkScheme, err := requireKeyScheme(rawScheme, "key scheme (LMK)")
		if err != nil {
			return nil, err
		}
		keySize := keySizeFor(lmkScheme)

		var wrapLMK []byte
		var wrapCipher []byte
		wrapScheme := lmkScheme
		if withWrap {
			next, err := reader.Peek()
			if err != nil {
				return nil, err
			}
			if next == ';' {
				if err := reader.Expect(';', "delimiter"); err != nil {
					return nil, err
				}
				wrapFlag, err := reader.ReadOne("ZMK/TMK flag")
				if err != nil {
					return nil, err
				}
				var wrapType string
				switch wrapFlag {
				case '0':
					wrapType = keyZMK
				case '1':
					wrapType = keyTMK
				default:
					return nil, protocol.NewCommandError("ZMK/TMK flag must be '0' or '1'")
				}
				wrapLMK, err = deps.Keys.KeyByType(wrapType)
				if err != nil {
					return nil, err
				}
				first, err := reader.Peek()
				if err != nil {
					return nil, err
				}
				if isDoubleScheme(first) {
					if _, err := reader.ReadOne("wrap key scheme"); err != nil {
						return nil, err
					}
					wrapCipher, err = reader.HexBytes(doubleKeyHexChars, "double-length ZMK/TMK cipher")
				} else if reader.RemainingSize() == doubleKeyHexChars+1 {
					wrapCipher, err = reader.HexBytes(doubleKeyHexChars, "double-length ZMK/TMK cipher")
				} else {
					wrapCipher, err = reader.HexBytes(singleKeyHexChars, "single-length ZMK/TMK cipher")
				}
				if err != nil {
					return nil, err
				}
				rawWrapScheme, err := reader.ReadOne("key scheme (ZMK/TMK)")
				if err != nil {
					return nil, err
				}
				wrapScheme, err = requireKeyScheme(rawWrapScheme, "key scheme (ZMK/TMK)")
				if err != nil {
					return nil, err
				}
				if keySizeFor(wrapScheme) != keySize {
					return nil, protocol.NewCommandError("key scheme (ZMK/TMK) length must match LMK scheme")
				}
			} else {
				wrapLMK, err = deps.Keys.KeyByType(keyZMK)
				if err != nil {
					return nil, err
				}
				first, err := reader.Peek()
				if err != nil {
					return nil, err
				}
				if isDoubleScheme(first) {
					if _, err := reader.ReadOne("ZMK scheme"); err != nil {
						return nil, err
					}
					wrapCipher, err = reader.HexBytes(doubleKeyHexChars, "double-length ZMK cipher")
				} else if reader.RemainingSize() == doubleKeyHexChars {
					wrapCipher, err = reader.HexBytes(doubleKeyHexChars, "double-length ZMK cipher")
				} else {
					wrapCipher, err = reader.HexBytes(singleKeyHexChars, "single-length ZMK cipher")
				}
				if err != nil {
					return nil, err
				}
			}
		}
		if err := requireNoTrailing(reader, "A0"); err != nil {
			return nil, err
		}

		key, err := deps.Random.Bytes(keySize)
		if err != nil {
			return nil, err
		}
		keyUnderLMK, err := trace.TripleDESEncrypt(targetLMK, key)
		if err != nil {
			return nil, err
		}
		kcv, err := crypto.CheckValue(key, kcvShortBytes)
		if err != nil {
			return nil, err
		}
		trace.debugf("racal.keygen",
			"racal keygen command=A0 target=%s scheme=%c key_length=%d key_hex=%s kcv_hex=%s",
			keyType, lmkScheme, len(key), protocol.EncodeLower(key), protocol.EncodeLower(kcv))

		if !withWrap {
			return protocol.Join(schemePrefix(lmkScheme), protocol.HexOf(keyUnderLMK), protocol.HexOf(kcv)), nil
		}
		wrapKey, err := trace.TripleDESDecrypt(wrapLMK, wrapCipher)
		if err != nil {
			return nil, err
		}
		keyUnderWrap, err := trace.DESCrypt(wrapKey, key, true)
		if err != nil {
			return nil, err
		}
		return protocol.Join(
			schemePrefix(lmkScheme),
			protocol.HexOf(keyUnderLMK),
			schemePrefix(wrapScheme),
			protocol.HexOf(keyUnderWrap),
			protocol.HexOf(kcv),
		), nil
	}
}

// importKeyUnderZMK 实现 A6：把 ZMK 保护的密钥导入到目标 LMK。
func importKeyUnderZMK(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		keyType, err := reader.Text(3, "target LMK type")
		if err != nil {
			return nil, err
		}
		targetLMK, err := deps.Keys.KeyByType(keyType)
		if err != nil {
			return nil, err
		}
		lmk, err := deps.Keys.KeyByType(keyZMK)
		if err != nil {
			return nil, err
		}

		_, zmkCipher, err := readTypedKeyCipher(reader, "ZMK cipher")
		if err != nil {
			return nil, err
		}
		_, workKeyCipher, err := readTypedKeyCipher(reader, "working key cipher")
		if err != nil {
			return nil, err
		}
		rawScheme, err := reader.ReadOne("key scheme (LMK)")
		if err != nil {
			return nil, err
		}
		lmkScheme, err := requireKeyScheme(rawScheme, "key scheme (LMK)")
		if err != nil {
			return nil, err
		}
		if keySizeFor(lmkScheme) != len(workKeyCipher) {
			return nil, protocol.NewCommandError("key scheme (LMK) does not match imported key length")
		}
		if err := requireNoTrailing(reader, "A6"); err != nil {
			return nil, err
		}

		zmk, err := trace.TripleDESDecrypt(lmk, zmkCipher)
		if err != nil {
			return nil, err
		}
		workKey, err := trace.DESCrypt(zmk, workKeyCipher, false)
		if err != nil {
			return nil, err
		}
		encrypted, err := trace.TripleDESEncrypt(targetLMK, workKey)
		if err != nil {
			return nil, err
		}
		kcv, err := crypto.CheckValue(workKey, kcvShortBytes)
		if err != nil {
			return nil, err
		}
		trace.debugf("racal.keygen",
			"racal keygen command=A6 target=%s key_length=%d key_hex=%s kcv_hex=%s",
			keyType, len(workKey), protocol.EncodeLower(workKey), protocol.EncodeLower(kcv))
		return protocol.Join(schemePrefix(lmkScheme), protocol.HexOf(encrypted), protocol.HexOf(kcv)), nil
	}
}

// exportKeyUnderZMK 实现 A8：把目标 LMK 保护的密钥导出到 ZMK 下。
func exportKeyUnderZMK(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		keyType, err := reader.Text(3, "source LMK type")
		if err != nil {
			return nil, err
		}
		sourceLMK, err := deps.Keys.KeyByType(keyType)
		if err != nil {
			return nil, err
		}
		lmk, err := deps.Keys.KeyByType(keyZMK)
		if err != nil {
			return nil, err
		}

		_, zmkCipher, err := readTypedKeyCipher(reader, "ZMK cipher")
		if err != nil {
			return nil, err
		}
		_, workKeyCipher, err := readTypedKeyCipher(reader, "working key cipher")
		if err != nil {
			return nil, err
		}
		rawScheme, err := reader.ReadOne("key scheme (ZMK)")
		if err != nil {
			return nil, err
		}
		zmkScheme, err := requireKeyScheme(rawScheme, "key scheme (ZMK)")
		if err != nil {
			return nil, err
		}
		if keySizeFor(zmkScheme) != len(workKeyCipher) {
			return nil, protocol.NewCommandError("key scheme (ZMK) does not match exported key length")
		}
		if err := requireNoTrailing(reader, "A8"); err != nil {
			return nil, err
		}

		zmk, err := trace.TripleDESDecrypt(lmk, zmkCipher)
		if err != nil {
			return nil, err
		}
		workKey, err := trace.TripleDESDecrypt(sourceLMK, workKeyCipher)
		if err != nil {
			return nil, err
		}
		exported, err := trace.DESCrypt(zmk, workKey, true)
		if err != nil {
			return nil, err
		}
		kcv, err := crypto.CheckValue(workKey, kcvShortBytes)
		if err != nil {
			return nil, err
		}
		trace.debugf("racal.keygen",
			"racal keygen command=A8 source=%s key_length=%d key_hex=%s kcv_hex=%s",
			keyType, len(workKey), protocol.EncodeLower(workKey), protocol.EncodeLower(kcv))
		return protocol.Join(schemePrefix(zmkScheme), protocol.HexOf(exported), protocol.HexOf(kcv)), nil
	}
}

// generateZPK 实现 IA：生成 ZPK。
func generateZPK(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		zmkCipher, err := readWrapKeyCipher(reader, "ZMK cipher")
		if err != nil {
			return nil, err
		}
		suffix, err := readKeySuffix(reader)
		if err != nil {
			return nil, err
		}
		return generateAndWrapUnderParent(deps, "IA", keyZMK, keyZPK, zmkCipher, suffix, trace)
	}
}

// generateZEKZAK 实现 FI：按用途生成 ZEK / ZAK。
func generateZEKZAK(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		usage, err := reader.ModeEnabled("key usage")
		if err != nil {
			return nil, err
		}
		zmkCipher, err := readWrapKeyCipher(reader, "ZMK cipher")
		if err != nil {
			return nil, err
		}
		suffix, err := readKeySuffix(reader)
		if err != nil {
			return nil, err
		}
		usageCode := keyZEK
		if usage {
			usageCode = keyZAK
		}
		return generateAndWrapUnderParent(deps, "FI", keyZMK, usageCode, zmkCipher, suffix, trace)
	}
}

// generateTMKTPKPVK 实现 HC：在当前 TMK（002）下生成子 TMK / TPK / PVK（002）。
func generateTMKTPKPVK(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		tmkCipher, err := readWrapKeyCipher(reader, "TMK cipher")
		if err != nil {
			return nil, err
		}
		suffix, err := readKeySuffix(reader)
		if err != nil {
			return nil, err
		}
		return generateAndWrapUnderParent(deps, "HC", keyTMK, keyTMK, tmkCipher, suffix, trace)
	}
}

// generateTAK 实现 HA：在当前 TMK（002）下生成 TAK（003）。
func generateTAK(deps *Deps) Handler {
	return func(request *protocol.Request, trace *Trace) ([]byte, error) {
		reader := protocol.NewFieldReader(request.Body)
		tmkCipher, err := readWrapKeyCipher(reader, "TMK cipher")
		if err != nil {
			return nil, err
		}
		suffix, err := readKeySuffix(reader)
		if err != nil {
			return nil, err
		}
		return generateAndWrapUnderParent(deps, "HA", keyTMK, keyTAK, tmkCipher, suffix, trace)
	}
}
