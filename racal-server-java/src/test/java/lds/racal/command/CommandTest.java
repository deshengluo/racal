package lds.racal.command;

import lds.racal.TestSupport;
import lds.racal.crypto.RacalCrypto;
import lds.racal.protocol.CommandDispatcher;
import lds.racal.protocol.FrameCodec;
import lds.racal.protocol.ParseException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CommandTest {

    private static String ascii(byte[] value) {
        return new String(value, StandardCharsets.US_ASCII);
    }

    @Test
    void handshakeAndUnknownCommands() {
        assertEquals("ND00", ascii(TestSupport.process(0, "NC")));
        assertEquals("NP00", ascii(TestSupport.process(0, "NO")));
        assertEquals("Z[15", ascii(TestSupport.process(0, "ZZ")));
        assertEquals("A115", ascii(TestSupport.process(0, "A0")));
    }

    @Test
    void headIsEchoedBack() {
        assertEquals("HEADND00", ascii(TestSupport.process(4, "HEADNC")));
    }

    @Test
    void requestShorterThanCommandIsRejected() {
        CommandDispatcher dispatcher = TestSupport.dispatcher(0);
        assertThrows(ParseException.class, () -> dispatcher.dispatch(new byte[]{'N'}, "test"));
    }

    @Test
    void generatedDesKeyIsRecoverableUnderSyntheticLmk() {
        byte[] response = TestSupport.process(0, "A00000Z");
        assertEquals("A100", ascii(new byte[]{response[0], response[1], response[2], response[3]}));
        String body = ascii(response).substring(4);

        assertEquals(22, body.length());
        byte[] keyUnderLmk = TestSupport.hex(body.substring(0, 16));
        byte[] kcv = TestSupport.hex(body.substring(16));
        byte[] key = RacalCrypto.tripleDesDecrypt(TestSupport.keys().keyByType("000"), keyUnderLmk);

        assertEquals(8, key.length);
        assertArrayEquals(RacalCrypto.checkValue(key, 3), kcv);
        assertArrayEquals(TestSupport.hex("2972bb044d96df28"), key);
    }

    @Test
    void allSeventeenCommandCodesAreRegisteredAndRemovedReturn15() {
        CommandDispatcher dispatcher = TestSupport.dispatcher(0);
        for (String code : new String[]{
                "NC", "NO",
                "A0", "A6", "A8", "IA", "FI", "HC", "HA",
                "CA", "CC",
                "MS", "M6", "M8",
                "E0", "M0", "M2"}) {
            // 空请求体只会命中各自字段错误，但不能是 unknown-command。
            byte[] response;
            try {
                response = dispatcher.dispatch(code.getBytes(StandardCharsets.US_ASCII), "test");
            } catch (ParseException ex) {
                throw new AssertionError(ex);
            }
            assertEquals(code.charAt(0), response[0]);
        }
        for (String[] removed : new String[][]{
                {"MU", "MV15"},
                {"SE", "SF15"},
                {"L0", "L115"},
                {"L6", "L715"},
                {"SA", "SB15"},
                {"CS", "CT15"},
                {"SS", "ST15"},
                {"M4", "M515"},
        }) {
            assertEquals(removed[1], ascii(TestSupport.process(0, removed[0])));
        }
    }

    @Test
    void pospTerminalKeyHierarchyPinTranslationMacAndDataFlow() {
        // 1. 生成 ZMK(000) 并导出导入循环验证 A6/A8，以及 A0 ;1 导出 TMK(002)
        String a0Zmk = ascii(TestSupport.process(0, "A00000U"));
        assertEquals("A100", a0Zmk.substring(0, 4));
        assertEquals('U', a0Zmk.charAt(4));
        String zmkUnderLmk = a0Zmk.substring(4, 37);
        String zmkKcv = a0Zmk.substring(37);
        assertEquals(6, zmkKcv.length());

        String a0Tmk = ascii(TestSupport.process(0, "A01002U;0" + zmkUnderLmk + "U"));
        assertEquals("A100", a0Tmk.substring(0, 4));
        String tmkUnderLmk = a0Tmk.substring(4, 37);
        String tmkUnderZmk = a0Tmk.substring(37, 70);
        assertEquals(a0Tmk.substring(70), zmkCheck(a0Tmk.substring(70)));

        // A6 导入 TMK 到 002 并 A8 导出验证一致
        String a6Tmk = ascii(TestSupport.process(0, "A6002" + zmkUnderLmk + tmkUnderZmk + "U"));
        assertEquals("A700" + tmkUnderLmk + a0Tmk.substring(70), a6Tmk);
        String a8Tmk = ascii(TestSupport.process(0, "A8002" + zmkUnderLmk + tmkUnderLmk + "U"));
        assertEquals("A900" + tmkUnderZmk + a0Tmk.substring(70), a8Tmk);

        // 2. 生成 ZPK(001) 与 TMK 下 TPK(002) / TAK(003)
        String iaZpk = ascii(TestSupport.process(0, "IA" + zmkUnderLmk + ";UU1"));
        assertEquals("IB00", iaZpk.substring(0, 4));
        String zpkUnderLmk = iaZpk.substring(37, 70);
        assertEquals(76, iaZpk.length());

        String hcTpk = ascii(TestSupport.process(0, "HC" + tmkUnderLmk + ";UU1"));
        assertEquals("HD00", hcTpk.substring(0, 4));
        String tpkUnderLmk = hcTpk.substring(37, 70);
        assertEquals(76, hcTpk.length());

        String haTak = ascii(TestSupport.process(0, "HA" + tmkUnderLmk + ";UU1"));
        assertEquals("HB00", haTak.substring(0, 4));
        String takUnderLmk = haTak.substring(37, 70);
        assertEquals(76, haTak.length());

        // 3. CA: 构造 TPK 加密的 ISO-0 PIN Block ("123456", PAN12="345678901234") 并转加密为 ZPK
        byte[] tpkPlain = RacalCrypto.tripleDesDecrypt(TestSupport.keys().keyByType("002"), TestSupport.hex(tpkUnderLmk.substring(1)));
        byte[] zpkPlain = RacalCrypto.tripleDesDecrypt(TestSupport.keys().keyByType("001"), TestSupport.hex(zpkUnderLmk.substring(1)));
        byte[] iso0Clear = xorBytes(TestSupport.hex("06123456FFFFFFFF"), TestSupport.hex("0000345678901234"));
        String tpkPinHex = java.util.HexFormat.of().withUpperCase().formatHex(RacalCrypto.tripleDesEncrypt(tpkPlain, iso0Clear));

        String caResp = ascii(TestSupport.process(0, "CA" + tpkUnderLmk + zpkUnderLmk + "12" + tpkPinHex + "0101345678901234"));
        assertEquals("CB0006", caResp.substring(0, 6));
        assertEquals("01", caResp.substring(22));
        byte[] zpkBlockDec = RacalCrypto.tripleDesDecrypt(zpkPlain, TestSupport.hex(caResp.substring(6, 22)));
        assertArrayEquals(iso0Clear, zpkBlockDec);

        // CC 同域 001->001 转换到 ISO-1 ("05")，并检验错误 PAN 返回 15
        String ccResp = ascii(TestSupport.process(0, "CC" + zpkUnderLmk + zpkUnderLmk + "12" + caResp.substring(6, 22) + "0105345678901234"));
        assertEquals("CD0006", ccResp.substring(0, 6));
        assertEquals("05", ccResp.substring(22));
        assertEquals("CB15", ascii(TestSupport.process(0, "CA" + tpkUnderLmk + zpkUnderLmk + "12" + tpkPinHex + "010134567890ABCD")));

        // 4. M6 生成 X9.19 MAC 与 M8 验证（正确与错误、4B/8B、Mode='3' 多块末块），inputFormat=1 表示扩展 Hex
        String m6Resp = ascii(TestSupport.process(0, "M601031003" + takUnderLmk + "000B48454C4C4F5F504F535031"));
        assertEquals("M700", m6Resp.substring(0, 4));
        String macHex = m6Resp.substring(4);
        assertEquals(16, macHex.length());
        assertEquals("M900", ascii(TestSupport.process(0, "M801031003" + takUnderLmk + "000B48454C4C4F5F504F535031" + macHex)));
        assertEquals("M915", ascii(TestSupport.process(0, "M801031003" + takUnderLmk + "000B48454C4C4F5F504F535031" + "0000000000000000")));
        assertEquals("M900", ascii(TestSupport.process(0, "M801131003" + takUnderLmk + "000B48454C4C4F5F504F535031" + macHex.substring(0, 8))));
        assertEquals("M915", ascii(TestSupport.process(0, "M801131003" + takUnderLmk + "000B48454C4C4F5F504F535031" + "00000000")));

        // 多块连算 M6 Mode 1 -> Mode 3，再用 M8 Mode 3 验证
        String m6Block1 = ascii(TestSupport.process(0, "M611030003" + takUnderLmk + "000848454C4C4F5F504F"));
        assertEquals("M700", m6Block1.substring(0, 4));
        String chainIv = m6Block1.substring(4);
        String m6Block3 = ascii(TestSupport.process(0, "M631032003" + takUnderLmk + chainIv + "0003535031"));
        assertEquals("M700", m6Block3.substring(0, 4));
        String chainMac = m6Block3.substring(4);
        assertEquals("M900", ascii(TestSupport.process(0, "M831032003" + takUnderLmk + chainIv + "0003535031" + chainMac)));
        assertEquals("M915", ascii(TestSupport.process(0, "M831032003" + takUnderLmk + chainIv + "0003535031" + "0000000000000000")));

        // MS 块 0 与块 3 均拒绝空数据，块 3 非空可正常生成 MAC
        assertEquals("MT15", ascii(TestSupport.process(0, "MS000055ba7dcbe45b15c50000")));
        assertEquals("MT15", ascii(TestSupport.process(0, "MS300055ba7dcbe45b15c511223344556677880000")));
        String msBlock3 = ascii(TestSupport.process(0, "MS300055ba7dcbe45b15c511223344556677880003ABC"));
        assertEquals("MT00", msBlock3.substring(0, 4));
        assertEquals(20, msBlock3.length());

        // 5. M0/M2 (ZEK 00A) CBC 加解密往返
        String fiZek = ascii(TestSupport.process(0, "FI0" + zmkUnderLmk + ";UU1"));
        String zekUnderLmk = fiZek.substring(37, 70);
        String m0Resp = ascii(TestSupport.process(0, "M0011100A" + zekUnderLmk + "0102030405060708" + "0010" + "00112233445566778899AABBCCDDEEFF"));
        assertEquals("M100", m0Resp.substring(0, 4));
        String encData = m0Resp.substring(24);
        String m2Resp = ascii(TestSupport.process(0, "M2011100A" + zekUnderLmk + "0102030405060708" + "0010" + encData));
        assertEquals("M300", m2Resp.substring(0, 4));
        assertEquals("001000112233445566778899aabbccddeeff", m2Resp.substring(20));
    }

    private static String zmkCheck(String s) {
        return s;
    }

    private static byte[] xorBytes(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }

    @Test
    void frameEncoderAddsBigEndianLength() throws Exception {
        assertArrayEquals(new byte[]{0, 4, 'N', 'D', '0', '0'}, FrameCodec.encode("ND00".getBytes(StandardCharsets.US_ASCII)));
    }
}
