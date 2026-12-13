package lds.racal.crypto;

import lds.boot.crypto.Cryptos;
import lds.racal.protocol.CommandException;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.DESEngine;
import org.bouncycastle.crypto.engines.DESedeEngine;
import org.bouncycastle.crypto.params.KeyParameter;

import java.util.Arrays;

/**
 * 分组运算使用 ECB/NoPadding。单 DES 接受 8 字节密钥，
 * 双长度 3DES 接受 16 字节并扩展为 K1‖K2‖K1。
 */
public final class RacalCrypto {

    public static final int DES_BLOCK_SIZE = 8;

    private RacalCrypto() {
    }

    public static byte[] desEncrypt(byte[] key, byte[] data) {
        requireKey(key, DES_BLOCK_SIZE, "DES");
        return Cryptos.desEncrypt(key, data, Cryptos.Padding.NO);
    }

    public static byte[] desDecrypt(byte[] key, byte[] data) {
        requireKey(key, DES_BLOCK_SIZE, "DES");
        return Cryptos.desDecrypt(key, data, Cryptos.Padding.NO);
    }

    public static byte[] tripleDesEncrypt(byte[] key, byte[] data) {
        requireKey(key, 2 * DES_BLOCK_SIZE, "3DES");
        return Cryptos.desEncrypt(expandTripleDes(key), data, Cryptos.Padding.NO);
    }

    public static byte[] tripleDesDecrypt(byte[] key, byte[] data) {
        requireKey(key, 2 * DES_BLOCK_SIZE, "3DES");
        return Cryptos.desDecrypt(expandTripleDes(key), data, Cryptos.Padding.NO);
    }

    public static byte[] desCbcMac(byte[] key, byte[] data) {
        return desCbcMacWithIv(key, new byte[DES_BLOCK_SIZE], data);
    }

    public static byte[] desCbcMacWithIv(byte[] key, byte[] iv, byte[] data) {
        requireKey(key, DES_BLOCK_SIZE, "DES");
        requireIv(iv, DES_BLOCK_SIZE, "DES");
        return cbcMac(new DESEngine(), key, iv, data);
    }

    public static byte[] tripleDesCbcMac(byte[] key, byte[] data) {
        return tripleDesCbcMacWithIv(key, new byte[DES_BLOCK_SIZE], data);
    }

    public static byte[] tripleDesCbcMacWithIv(byte[] key, byte[] iv, byte[] data) {
        requireKey(key, 2 * DES_BLOCK_SIZE, "3DES");
        requireIv(iv, DES_BLOCK_SIZE, "3DES");
        return cbcMac(new DESedeEngine(), expandTripleDes(key), iv, data);
    }

    private static byte[] cbcMac(BlockCipher engine, byte[] key, byte[] iv, byte[] data) {
        if (data.length == 0) {
            return Arrays.copyOf(iv, iv.length);
        }
        int blockSize = engine.getBlockSize();
        if (data.length % blockSize != 0) {
            throw new CommandException("MAC data length must be a multiple of block size");
        }
        engine.init(true, new KeyParameter(key));
        byte[] state = Arrays.copyOf(iv, blockSize);
        byte[] block = new byte[blockSize];
        for (int offset = 0; offset < data.length; offset += blockSize) {
            for (int i = 0; i < blockSize; i++) {
                block[i] = (byte) (state[i] ^ data[offset + i]);
            }
            engine.processBlock(block, 0, state, 0);
        }
        return state;
    }

    /** DES/3DES CBC 加解密，返回 {输出数据, 末组链式 IV}。 */
    public static CbcResult desCryptCbc(byte[] key, byte[] iv, byte[] data, boolean encrypt) {
        requireIv(iv, DES_BLOCK_SIZE, "DES/3DES");
        if (data.length == 0 || data.length % DES_BLOCK_SIZE != 0) {
            throw new CommandException("CBC data length must be a positive multiple of 8");
        }
        byte[] out = new byte[data.length];
        byte[] state = Arrays.copyOf(iv, DES_BLOCK_SIZE);
        byte[] block = new byte[DES_BLOCK_SIZE];
        for (int offset = 0; offset < data.length; offset += DES_BLOCK_SIZE) {
            if (encrypt) {
                for (int i = 0; i < DES_BLOCK_SIZE; i++) {
                    block[i] = (byte) (data[offset + i] ^ state[i]);
                }
                byte[] encrypted = desCrypt(key, block, true);
                System.arraycopy(encrypted, 0, out, offset, DES_BLOCK_SIZE);
                System.arraycopy(encrypted, 0, state, 0, DES_BLOCK_SIZE);
            } else {
                System.arraycopy(data, offset, block, 0, DES_BLOCK_SIZE);
                byte[] decrypted = desCrypt(key, block, false);
                for (int i = 0; i < DES_BLOCK_SIZE; i++) {
                    out[offset + i] = (byte) (decrypted[i] ^ state[i]);
                }
                System.arraycopy(block, 0, state, 0, DES_BLOCK_SIZE);
            }
        }
        return new CbcResult(out, state);
    }

    public static boolean constantTimeEquals(byte[] left, byte[] right) {
        return java.security.MessageDigest.isEqual(left, right);
    }

    public record CbcResult(byte[] data, byte[] outIv) {
    }

    /** 8 字节走单 DES，16 字节走 2-key 3DES，其他长度返回业务错误。 */
    public static byte[] desCrypt(byte[] key, byte[] data, boolean encrypt) {
        if (key.length == DES_BLOCK_SIZE) {
            return encrypt ? desEncrypt(key, data) : desDecrypt(key, data);
        }
        if (key.length == 2 * DES_BLOCK_SIZE) {
            return encrypt ? tripleDesEncrypt(key, data) : tripleDesDecrypt(key, data);
        }
        throw new CommandException("working key must be 8 or 16 bytes");
    }

    /** 3DES 体系 KCV：加密全零块后取前 size 字节。 */
    public static byte[] checkValue(byte[] key, int size) {
        byte[] encrypted = key.length == DES_BLOCK_SIZE
                ? desEncrypt(key, new byte[DES_BLOCK_SIZE])
                : tripleDesEncrypt(key, new byte[2 * DES_BLOCK_SIZE]);
        return truncate(encrypted, size);
    }

    private static byte[] truncate(byte[] value, int size) {
        if (size < 0 || size > value.length) {
            throw new CommandException("KCV length is outside the available range");
        }
        return Arrays.copyOf(value, size);
    }

    private static byte[] expandTripleDes(byte[] key) {
        byte[] expanded = Arrays.copyOf(key, 24);
        System.arraycopy(key, 0, expanded, 16, 8);
        return expanded;
    }

    private static void requireKey(byte[] key, int size, String algorithm) {
        if (key == null || key.length != size) {
            throw new CommandException(algorithm + " key must be " + size + " bytes");
        }
    }

    private static void requireIv(byte[] iv, int size, String algorithm) {
        if (iv == null || iv.length != size) {
            throw new CommandException(algorithm + " IV must be " + size + " bytes");
        }
    }
}
