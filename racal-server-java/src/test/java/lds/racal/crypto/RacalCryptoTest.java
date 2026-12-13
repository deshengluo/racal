package lds.racal.crypto;

import lds.racal.protocol.CommandException;
import org.junit.jupiter.api.Test;

import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class RacalCryptoTest {

    private static byte[] hex(String text) {
        return HexFormat.of().parseHex(text);
    }

    @Test
    void desMatchesStandardVector() {
        byte[] key = hex("133457799bbcdff1");
        byte[] plain = hex("0123456789abcdef");
        byte[] encrypted = RacalCrypto.desEncrypt(key, plain);
        assertArrayEquals(hex("85e813540f0ab405"), encrypted);
        assertArrayEquals(plain, RacalCrypto.desDecrypt(key, encrypted));
    }

    @Test
    void tripleDesUsesTwoKeyK1K2K1() {
        byte[] key = hex("0123456789abcdeffedcba9876543210");
        byte[] data = hex("41424344454647483132333435363738");
        byte[] encrypted = RacalCrypto.tripleDesEncrypt(key, data);
        assertArrayEquals(data, RacalCrypto.tripleDesDecrypt(key, encrypted));
        assertArrayEquals(
                lds.boot.crypto.Cryptos.desEncrypt(hex("0123456789abcdeffedcba98765432100123456789abcdef"),
                        data, lds.boot.crypto.Cryptos.Padding.NO),
                encrypted);
    }

    @Test
    void rejectsInvalidKeyLengths() {
        byte[] key8 = hex("0123456789abcdef");
        byte[] key16 = hex("0123456789abcdeffedcba9876543210");
        assertThrows(CommandException.class, () -> RacalCrypto.desEncrypt(key16, new byte[8]));
        assertThrows(CommandException.class, () -> RacalCrypto.tripleDesEncrypt(key8, new byte[8]));
        assertThrows(CommandException.class, () -> RacalCrypto.desCrypt(new byte[10], new byte[8], true));
    }

    @Test
    void rejectsNonBlockAlignedData() {
        assertThrows(RuntimeException.class, () -> RacalCrypto.desEncrypt(
                hex("0123456789abcdef"), new byte[7]));
    }

    @Test
    void checkValuesUseZeroBlockPrefix() {
        byte[] key8 = hex("0123456789abcdef");
        assertArrayEquals(
                java.util.Arrays.copyOf(RacalCrypto.desEncrypt(key8, new byte[8]), 4),
                RacalCrypto.checkValue(key8, 4));
        byte[] key16 = hex("0123456789abcdeffedcba9876543210");
        assertArrayEquals(
                java.util.Arrays.copyOf(RacalCrypto.tripleDesEncrypt(key16, new byte[16]), 8),
                RacalCrypto.checkValue(key16, 8));
    }

    @Test
    void emptyInputProducesEmptyOutput() {
        assertEquals(0, RacalCrypto.desEncrypt(hex("0123456789abcdef"), new byte[0]).length);
        assertEquals(0, RacalCrypto.tripleDesEncrypt(
                hex("0123456789abcdeffedcba9876543210"), new byte[0]).length);
    }
}
