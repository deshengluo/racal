package command

import (
	"racal-server-go/internal/protocol"
)

const (
	markerVariantDouble = 'U'
	markerDoubleLength  = 'X'
	markerSingleLength  = 'Z'

	singleKeyHexChars = 16
	doubleKeyHexChars = 32

	kcvShortBytes = 3
	kcvLongBytes  = 8
)

type keySuffix struct {
	wrapScheme byte
	lmkScheme  byte
	kcvBytes   int
}

func isDoubleScheme(scheme byte) bool {
	return scheme == markerVariantDouble || scheme == markerDoubleLength
}

func requireKeyScheme(scheme byte, field string) (byte, error) {
	if scheme != markerSingleLength && !isDoubleScheme(scheme) {
		return 0, protocol.NewCommandError("unsupported " + field + ": expected 'Z', 'U', or 'X'")
	}
	return scheme, nil
}

func schemePrefix(scheme byte) []byte {
	if isDoubleScheme(scheme) {
		return []byte{scheme}
	}
	return nil
}

func keySizeFor(scheme byte) int {
	if isDoubleScheme(scheme) {
		return 16
	}
	return 8
}

func requireNoTrailing(reader *protocol.FieldReader, command string) error {
	if reader.RemainingSize() != 0 {
		return protocol.NewCommandError(command + " request has trailing bytes")
	}
	return nil
}

func readTypedKeyCipher(reader *protocol.FieldReader, field string) (byte, []byte, error) {
	first, err := reader.Peek()
	if err != nil {
		return 0, nil, err
	}
	if isDoubleScheme(first) {
		if _, err := reader.ReadOne("key scheme"); err != nil {
			return 0, nil, err
		}
		cipher, err := reader.HexBytes(doubleKeyHexChars, field)
		return first, cipher, err
	}
	cipher, err := reader.HexBytes(singleKeyHexChars, field)
	return markerSingleLength, cipher, err
}

func readWrapKeyCipher(reader *protocol.FieldReader, field string) ([]byte, error) {
	first, err := reader.Peek()
	if err != nil {
		return nil, err
	}
	if isDoubleScheme(first) {
		if _, err := reader.ReadOne("wrap key scheme"); err != nil {
			return nil, err
		}
		return reader.HexBytes(doubleKeyHexChars, field)
	}
	if reader.RemainingSize() > singleKeyHexChars {
		next, err := reader.PeekAt(singleKeyHexChars)
		if err != nil {
			return nil, err
		}
		if next != ';' {
			return reader.HexBytes(doubleKeyHexChars, field)
		}
	}
	return reader.HexBytes(singleKeyHexChars, field)
}

func readKeySuffix(reader *protocol.FieldReader) (keySuffix, error) {
	if reader.RemainingSize() == 0 {
		return keySuffix{
			wrapScheme: markerSingleLength,
			lmkScheme:  markerSingleLength,
			kcvBytes:   kcvLongBytes,
		}, nil
	}
	if err := reader.Expect(';', "parameter suffix separator"); err != nil {
		return keySuffix{}, err
	}
	rawWrap, err := reader.ReadOne("wrap key scheme")
	if err != nil {
		return keySuffix{}, err
	}
	wrapScheme, err := requireKeyScheme(rawWrap, "wrap key scheme")
	if err != nil {
		return keySuffix{}, err
	}
	rawLmk, err := reader.ReadOne("LMK key scheme")
	if err != nil {
		return keySuffix{}, err
	}
	lmkScheme, err := requireKeyScheme(rawLmk, "LMK key scheme")
	if err != nil {
		return keySuffix{}, err
	}
	if keySizeFor(wrapScheme) != keySizeFor(lmkScheme) {
		return keySuffix{}, protocol.NewCommandError("wrap key scheme and LMK key scheme lengths must match")
	}
	kcvMode, err := reader.ReadOne("KCV length mode")
	if err != nil {
		return keySuffix{}, err
	}
	var kcvBytes int
	switch kcvMode {
	case '0':
		kcvBytes = kcvLongBytes
	case '1':
		kcvBytes = kcvShortBytes
	default:
		return keySuffix{}, protocol.NewCommandError("KCV length mode must be '0' or '1'")
	}
	if err := requireNoTrailing(reader, "key generation"); err != nil {
		return keySuffix{}, err
	}
	return keySuffix{
		wrapScheme: wrapScheme,
		lmkScheme:  lmkScheme,
		kcvBytes:   kcvBytes,
	}, nil
}
