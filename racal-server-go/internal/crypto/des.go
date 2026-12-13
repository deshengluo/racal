// Package crypto 实现 Racal 指令使用的分组密码原语。
//
// 所有 ECB 运算均为 NoPadding：单 DES 接受 8 字节密钥，双长度 3DES 接受
// 16 字节并扩展为 K1‖K2‖K1。空输入返回空输出，
// 非分组对齐的数据返回业务错误。
package crypto

import (
	"crypto/des"
	"crypto/subtle"
	"fmt"
)

const (
	// DESBlockSize 是 DES/3DES 分组长度。
	DESBlockSize = 8
)

func ecbEncrypt(block cipherBlock, data []byte) ([]byte, error) {
	blockSize := block.BlockSize()
	if len(data) == 0 {
		return []byte{}, nil
	}
	if len(data)%blockSize != 0 {
		return nil, fmt.Errorf("data length %d is not a multiple of block size %d", len(data), blockSize)
	}
	out := make([]byte, len(data))
	for offset := 0; offset < len(data); offset += blockSize {
		block.Encrypt(out[offset:offset+blockSize], data[offset:offset+blockSize])
	}
	return out, nil
}

func ecbDecrypt(block cipherBlock, data []byte) ([]byte, error) {
	blockSize := block.BlockSize()
	if len(data) == 0 {
		return []byte{}, nil
	}
	if len(data)%blockSize != 0 {
		return nil, fmt.Errorf("data length %d is not a multiple of block size %d", len(data), blockSize)
	}
	out := make([]byte, len(data))
	for offset := 0; offset < len(data); offset += blockSize {
		block.Decrypt(out[offset:offset+blockSize], data[offset:offset+blockSize])
	}
	return out, nil
}

type cipherBlock interface {
	BlockSize() int
	Encrypt(dst, src []byte)
	Decrypt(dst, src []byte)
}

// DESEncrypt 使用单 DES/ECB/NoPadding 加密。
func DESEncrypt(key, data []byte) ([]byte, error) {
	if len(key) != DESBlockSize {
		return nil, fmt.Errorf("DES key must be 8 bytes")
	}
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("invalid DES key")
	}
	return ecbEncrypt(block, data)
}

// DESDecrypt 使用单 DES/ECB/NoPadding 解密。
func DESDecrypt(key, data []byte) ([]byte, error) {
	if len(key) != DESBlockSize {
		return nil, fmt.Errorf("DES key must be 8 bytes")
	}
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("invalid DES key")
	}
	return ecbDecrypt(block, data)
}

func tripleDESBlock(key []byte) (cipherBlock, error) {
	if len(key) != 2*DESBlockSize {
		return nil, fmt.Errorf("3DES key must be 16 bytes")
	}
	// Java 侧把双长度密钥扩展为 K1‖K2‖K1。
	expanded := make([]byte, 3*DESBlockSize)
	copy(expanded, key)
	copy(expanded[2*DESBlockSize:], key[:DESBlockSize])
	block, err := des.NewTripleDESCipher(expanded)
	if err != nil {
		return nil, fmt.Errorf("invalid 3DES key")
	}
	return block, nil
}

// TripleDESEncrypt 使用双长度 3DES/ECB/NoPadding 加密。
func TripleDESEncrypt(key, data []byte) ([]byte, error) {
	block, err := tripleDESBlock(key)
	if err != nil {
		return nil, err
	}
	return ecbEncrypt(block, data)
}

// TripleDESDecrypt 使用双长度 3DES/ECB/NoPadding 解密。
func TripleDESDecrypt(key, data []byte) ([]byte, error) {
	block, err := tripleDESBlock(key)
	if err != nil {
		return nil, err
	}
	return ecbDecrypt(block, data)
}

// DESCrypt 按密钥长度选择单 DES（8 字节）或双长度 3DES（16 字节）。
func DESCrypt(key, data []byte, encrypt bool) ([]byte, error) {
	switch len(key) {
	case DESBlockSize:
		if encrypt {
			return DESEncrypt(key, data)
		}
		return DESDecrypt(key, data)
	case 2 * DESBlockSize:
		if encrypt {
			return TripleDESEncrypt(key, data)
		}
		return TripleDESDecrypt(key, data)
	default:
		return nil, fmt.Errorf("working key must be 8 or 16 bytes")
	}
}

// CheckValue 计算 3DES 体系 KCV：加密全零块后取前 size 字节。
func CheckValue(key []byte, size int) ([]byte, error) {
	var encrypted []byte
	var err error
	if len(key) == DESBlockSize {
		encrypted, err = DESEncrypt(key, make([]byte, DESBlockSize))
	} else {
		encrypted, err = TripleDESEncrypt(key, make([]byte, 2*DESBlockSize))
	}
	if err != nil {
		return nil, err
	}
	return truncate(encrypted, size)
}

func truncate(value []byte, size int) ([]byte, error) {
	if size < 0 || size > len(value) {
		return nil, fmt.Errorf("KCV length is outside the available range")
	}
	out := make([]byte, size)
	copy(out, value[:size])
	return out, nil
}

// DESCBCMAC 计算单 DES CBC-MAC。空输入返回全零 IV。
func DESCBCMAC(key, data []byte) ([]byte, error) {
	return DESCBCMACWithIV(key, make([]byte, DESBlockSize), data)
}

// DESCBCMACWithIV 使用指定 8 字节 IV 计算单 DES CBC-MAC。
func DESCBCMACWithIV(key, iv, data []byte) ([]byte, error) {
	if len(key) != DESBlockSize {
		return nil, fmt.Errorf("DES key must be 8 bytes")
	}
	if len(iv) != DESBlockSize {
		return nil, fmt.Errorf("DES IV must be 8 bytes")
	}
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("invalid DES key")
	}
	return cbcMACWithIV(block, iv, data)
}

// TripleDESCBCMAC 计算双长度 3DES CBC-MAC。
func TripleDESCBCMAC(key, data []byte) ([]byte, error) {
	return TripleDESCBCMACWithIV(key, make([]byte, DESBlockSize), data)
}

// TripleDESCBCMACWithIV 使用指定 8 字节 IV 计算双长度 3DES CBC-MAC。
func TripleDESCBCMACWithIV(key, iv, data []byte) ([]byte, error) {
	if len(iv) != DESBlockSize {
		return nil, fmt.Errorf("3DES IV must be 8 bytes")
	}
	block, err := tripleDESBlock(key)
	if err != nil {
		return nil, err
	}
	return cbcMACWithIV(block, iv, data)
}

func cbcMACWithIV(block cipherBlock, iv, data []byte) ([]byte, error) {
	blockSize := block.BlockSize()
	if len(iv) != blockSize {
		return nil, fmt.Errorf("MAC IV length %d does not match block size %d", len(iv), blockSize)
	}
	if len(data) == 0 {
		out := make([]byte, blockSize)
		copy(out, iv)
		return out, nil
	}
	if len(data)%blockSize != 0 {
		return nil, fmt.Errorf("MAC data must contain whole blocks")
	}
	mac := make([]byte, blockSize)
	copy(mac, iv)
	for offset := 0; offset < len(data); offset += blockSize {
		for i := 0; i < blockSize; i++ {
			mac[i] ^= data[offset+i]
		}
		block.Encrypt(mac, mac)
	}
	return mac, nil
}

// DESCryptCBC 执行 DES/3DES CBC 加解密，返回输出数据与末组链式 IV。
func DESCryptCBC(key, iv, data []byte, encrypt bool) ([]byte, []byte, error) {
	if len(iv) != DESBlockSize {
		return nil, nil, fmt.Errorf("CBC IV must be 8 bytes")
	}
	if len(data) == 0 || len(data)%DESBlockSize != 0 {
		return nil, nil, fmt.Errorf("CBC data length must be a positive multiple of 8")
	}
	out := make([]byte, len(data))
	state := make([]byte, DESBlockSize)
	copy(state, iv)
	block := make([]byte, DESBlockSize)
	for offset := 0; offset < len(data); offset += DESBlockSize {
		if encrypt {
			for i := 0; i < DESBlockSize; i++ {
				block[i] = data[offset+i] ^ state[i]
			}
			encrypted, err := DESCrypt(key, block, true)
			if err != nil {
				return nil, nil, err
			}
			copy(out[offset:offset+DESBlockSize], encrypted)
			copy(state, encrypted)
		} else {
			copy(block, data[offset:offset+DESBlockSize])
			decrypted, err := DESCrypt(key, block, false)
			if err != nil {
				return nil, nil, err
			}
			for i := 0; i < DESBlockSize; i++ {
				out[offset+i] = decrypted[i] ^ state[i]
			}
			copy(state, block)
		}
	}
	return out, state, nil
}

// ConstantTimeEquals 对定长 MAC 做恒定时间比对。
func ConstantTimeEquals(left, right []byte) bool {
	return subtle.ConstantTimeCompare(left, right) == 1
}
