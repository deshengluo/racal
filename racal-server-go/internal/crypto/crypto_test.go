package crypto

import (
	"bytes"
	"crypto/des"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, text string) []byte {
	t.Helper()
	value, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestDESMatchesStandardVector(t *testing.T) {
	key := mustHex(t, "133457799bbcdff1")
	plain := mustHex(t, "0123456789abcdef")
	encrypted, err := DESEncrypt(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encrypted, mustHex(t, "85e813540f0ab405")) {
		t.Fatalf("unexpected ciphertext: %x", encrypted)
	}
	decrypted, err := DESDecrypt(key, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("round trip failed: %x", decrypted)
	}
}

func TestTripleDESUsesTwoKeyK1K2K1(t *testing.T) {
	key := mustHex(t, "0123456789abcdeffedcba9876543210")
	data := mustHex(t, "41424344454647483132333435363738")
	encrypted, err := TripleDESEncrypt(key, data)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := TripleDESDecrypt(key, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, data) {
		t.Fatalf("round trip failed: %x", decrypted)
	}

	// 双长度密钥按 K1‖K2‖K1 扩展，才能匹配标准 3DES 结果。
	expanded := append(append([]byte{}, key...), key[:8]...)
	referenceCipher, err := des.NewTripleDESCipher(expanded)
	if err != nil {
		t.Fatal(err)
	}
	reference := make([]byte, len(data))
	for offset := 0; offset < len(data); offset += des.BlockSize {
		referenceCipher.Encrypt(reference[offset:offset+des.BlockSize], data[offset:offset+des.BlockSize])
	}
	if !bytes.Equal(encrypted, reference) {
		t.Fatalf("3DES 未按 K1‖K2‖K1 扩展: %x != %x", encrypted, reference)
	}
}

func TestKeyAndBlockSizeChecks(t *testing.T) {
	key8 := mustHex(t, "0123456789abcdef")
	key16 := mustHex(t, "0123456789abcdeffedcba9876543210")
	if _, err := DESEncrypt(key16, make([]byte, 8)); err == nil {
		t.Fatal("DES 应拒绝 16 字节密钥")
	}
	if _, err := TripleDESEncrypt(key8, make([]byte, 8)); err == nil {
		t.Fatal("3DES 应拒绝 8 字节密钥")
	}
	if _, err := DESCrypt(make([]byte, 10), make([]byte, 8), true); err == nil {
		t.Fatal("DESCrypt 应拒绝 10 字节密钥")
	}
	if _, err := DESEncrypt(key8, make([]byte, 7)); err == nil {
		t.Fatal("DES 应拒绝非分组对齐数据")
	}
}

func TestCheckValuesUseZeroBlock(t *testing.T) {
	key8 := mustHex(t, "0123456789abcdef")
	zero8 := make([]byte, 8)
	encrypted, err := DESEncrypt(key8, zero8)
	if err != nil {
		t.Fatal(err)
	}
	kcv, err := CheckValue(key8, 4)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kcv, encrypted[:4]) {
		t.Fatalf("KCV 不匹配: %x != %x", kcv, encrypted[:4])
	}

	key16 := mustHex(t, "0123456789abcdeffedcba9876543210")
	zero16 := make([]byte, 16)
	encrypted, err = TripleDESEncrypt(key16, zero16)
	if err != nil {
		t.Fatal(err)
	}
	kcv, err = CheckValue(key16, 8)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kcv, encrypted[:8]) {
		t.Fatalf("3DES KCV 不匹配: %x != %x", kcv, encrypted[:8])
	}
}

func TestEmptyInputProducesEmptyOutput(t *testing.T) {
	key8 := mustHex(t, "0123456789abcdef")
	key16 := mustHex(t, "0123456789abcdeffedcba9876543210")
	for name, fn := range map[string]func([]byte, []byte) ([]byte, error){
		"des":    DESEncrypt,
		"3des":   TripleDESEncrypt,
		"des-d":  DESDecrypt,
		"3des-d": TripleDESDecrypt,
	} {
		key := key8
		if name == "3des" || name == "3des-d" {
			key = key16
		}
		out, err := fn(key, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(out) != 0 {
			t.Fatalf("%s: expected empty output, got %x", name, out)
		}
	}
}

func TestCBCMAC(t *testing.T) {
	key8 := mustHex(t, "0123456789abcdef")
	key16 := mustHex(t, "0123456789abcdeffedcba9876543210")
	data := mustHex(t, "4142434445464748")
	mac, err := DESCBCMAC(key8, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(mac) != 8 {
		t.Fatalf("unexpected DES MAC length: %d", len(mac))
	}
	if _, err := DESCBCMAC(key8, data[:7]); err == nil {
		t.Fatal("非分组对齐的 DES MAC 应失败")
	}
	if mac, err := DESCBCMAC(key8, nil); err != nil || !bytes.Equal(mac, make([]byte, 8)) {
		t.Fatalf("空输入应返回全零 8 字节 MAC: %x %v", mac, err)
	}

	mac, err = TripleDESCBCMAC(key16, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(mac) != 8 {
		t.Fatalf("unexpected 3DES MAC length: %d", len(mac))
	}
}
