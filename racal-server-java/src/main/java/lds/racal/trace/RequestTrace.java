package lds.racal.trace;

import lds.racal.crypto.RacalCrypto;
import lds.racal.protocol.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * 请求级 DEBUG/TRACE 轨迹。分发器在一轮处理前后 begin/end，指令与密码层通过
 * 静态方法输出关联日志。DEBUG/TRACE 会包含主密钥、工作密钥、明文和密文，
 * 只能在隔离联调环境启用。
 */
public final class RequestTrace {

    private static final RequestTrace ACTIVE = new RequestTrace();
    private static final ThreadLocal<RequestTrace> CURRENT = new ThreadLocal<>();

    private RequestTrace() {
    }

    public static void begin() {
        CURRENT.set(ACTIVE);
    }

    public static void end() {
        CURRENT.remove();
    }

    private static boolean active() {
        return CURRENT.get() != null;
    }

    public static void debugf(String loggerName, String format, Object... args) {
        if (!active()) {
            return;
        }
        Logger logger = LoggerFactory.getLogger(loggerName);
        if (logger.isDebugEnabled()) {
            logger.debug(format, args);
        }
    }

    private static void cryptoTrace(String alg, String op, byte[] key,
                                    byte[] iv, byte[] nextIv, byte[] input, byte[] output) {
        if (!active()) {
            return;
        }
        Logger logger = LoggerFactory.getLogger("racal.crypto");
        if (!logger.isTraceEnabled()) {
            return;
        }
        StringBuilder text = new StringBuilder()
                .append("racal crypto alg=").append(alg)
                .append(" op=").append(op)
                .append(" key_hex=").append(Hex.encode(key));
        if (iv != null) {
            text.append(" iv_hex=").append(Hex.encode(iv));
        }
        if (nextIv != null) {
            text.append(" next_iv_hex=").append(Hex.encode(nextIv));
        }
        text.append(" input_hex=").append(Hex.encode(input))
                .append(" output_hex=").append(Hex.encode(output));
        logger.trace(text.toString());
    }

    public static String text(byte[] data) {
        return new String(data, StandardCharsets.UTF_8);
    }

    /** 若字节可无损作为单行文本打印则输出 {@code text="..."}，否则回退为 {@code hex=...}。 */
    public static String formatDataField(byte[] data) {
        String decoded = tryDecodePrintableText(data);
        if (decoded != null) {
            return "text=\"" + decoded + "\"";
        }
        return "hex=" + Hex.encode(data);
    }

    public static boolean isPrintableText(byte[] data) {
        return tryDecodePrintableText(data) != null;
    }

    private static String tryDecodePrintableText(byte[] data) {
        CharBuffer chars;
        try {
            chars = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(data));
        } catch (CharacterCodingException ex) {
            return null;
        }
        String text = chars.toString();
        for (int i = 0; i < text.length(); ) {
            int cp = text.codePointAt(i);
            if (Character.isISOControl(cp)) {
                return null;
            }
            i += Character.charCount(cp);
        }
        return text;
    }

    public static byte[] desEncrypt(byte[] key, byte[] data) {
        byte[] out = RacalCrypto.desEncrypt(key, data);
        cryptoTrace("DES-ECB", "encrypt", key, null, null, data, out);
        return out;
    }

    public static byte[] desDecrypt(byte[] key, byte[] data) {
        byte[] out = RacalCrypto.desDecrypt(key, data);
        cryptoTrace("DES-ECB", "decrypt", key, null, null, data, out);
        return out;
    }

    public static byte[] tripleDesEncrypt(byte[] key, byte[] data) {
        byte[] out = RacalCrypto.tripleDesEncrypt(key, data);
        cryptoTrace("3DES-ECB", "encrypt", key, null, null, data, out);
        return out;
    }

    public static byte[] tripleDesDecrypt(byte[] key, byte[] data) {
        byte[] out = RacalCrypto.tripleDesDecrypt(key, data);
        cryptoTrace("3DES-ECB", "decrypt", key, null, null, data, out);
        return out;
    }

    public static byte[] desCbcMacWithIv(byte[] key, byte[] iv, byte[] data) {
        byte[] out = RacalCrypto.desCbcMacWithIv(key, iv, data);
        cryptoTrace("DES-CBC-MAC", "mac", key, iv, null, data, out);
        return out;
    }

    public static byte[] tripleDesCbcMacWithIv(byte[] key, byte[] iv, byte[] data) {
        byte[] out = RacalCrypto.tripleDesCbcMacWithIv(key, iv, data);
        cryptoTrace("3DES-CBC-MAC", "mac", key, iv, null, data, out);
        return out;
    }

    public static byte[] desCrypt(byte[] key, byte[] data, boolean encrypt) {
        byte[] out = RacalCrypto.desCrypt(key, data, encrypt);
        String alg = key.length == RacalCrypto.DES_BLOCK_SIZE ? "DES-ECB" : "3DES-ECB";
        cryptoTrace(alg, encrypt ? "encrypt" : "decrypt", key, null, null, data, out);
        return out;
    }

    public static RacalCrypto.CbcResult desCryptCbc(byte[] key, byte[] iv, byte[] data, boolean encrypt) {
        RacalCrypto.CbcResult result = RacalCrypto.desCryptCbc(key, iv, data, encrypt);
        String alg = key.length == RacalCrypto.DES_BLOCK_SIZE ? "DES-CBC" : "3DES-CBC";
        cryptoTrace(alg, encrypt ? "encrypt" : "decrypt", key, iv, result.outIv(), data, result.data());
        return result;
    }
}
