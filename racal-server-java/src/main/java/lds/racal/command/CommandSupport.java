package lds.racal.command;

import lds.racal.protocol.CommandException;
import lds.racal.protocol.FieldReader;
import lds.racal.protocol.Hex;

import java.io.ByteArrayOutputStream;

/**
 * 各指令共用的字段解析与密钥格式处理。
 */
final class CommandSupport {

    static final byte MARKER_VARIANT_DOUBLE = 'U';
    static final byte MARKER_DOUBLE_LENGTH = 'X';
    static final byte MARKER_SINGLE_LENGTH = 'Z';

    static final int SINGLE_KEY_HEX_CHARS = 16;
    static final int DOUBLE_KEY_HEX_CHARS = 32;

    static final int KCV_SHORT_BYTES = 3;
    static final int KCV_LONG_BYTES = 8;

    private CommandSupport() {
    }

    static byte[] hex(byte[] data) {
        return Hex.encode(data).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    }

    static byte[] upperHex(byte[] data) {
        return Hex.encodeUpper(data).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    }

    static byte[] join(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    static boolean isDoubleScheme(byte scheme) {
        return scheme == MARKER_VARIANT_DOUBLE || scheme == MARKER_DOUBLE_LENGTH;
    }

    static byte requireKeyScheme(byte scheme, String field) {
        if (scheme != MARKER_SINGLE_LENGTH && !isDoubleScheme(scheme)) {
            throw new CommandException("unsupported " + field + ": expected 'Z', 'U', or 'X'");
        }
        return scheme;
    }

    static byte[] schemePrefix(byte scheme) {
        return isDoubleScheme(scheme) ? new byte[]{scheme} : new byte[0];
    }

    static int keySizeFor(byte scheme) {
        return isDoubleScheme(scheme) ? 16 : 8;
    }

    static void requireNoTrailing(FieldReader reader, String command) {
        if (reader.remainingSize() != 0) {
            throw new CommandException(command + " request has trailing bytes");
        }
    }

    /**
     * 读取带可选双倍长前缀（'U' 或 'X'）的密钥密文；无前缀按单倍长 16 Hex 读取。
     */
    static TypedKey readTypedKeyCipher(FieldReader reader, String field) {
        byte first = reader.peek();
        if (isDoubleScheme(first)) {
            reader.readByte(field + " scheme");
            return new TypedKey(first, reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length " + field));
        }
        return new TypedKey(MARKER_SINGLE_LENGTH, reader.hexBytes(SINGLE_KEY_HEX_CHARS, "single-length " + field));
    }

    /**
     * 解析密钥交换/派发指令的 ZMK/TMK 字段：'U'/'X' 前缀表示双倍长；
     * 否则若第 17 字节不是 ';'，按隐式双倍长 32 Hex 读取。
     */
    static byte[] readWrapKeyCipher(FieldReader reader, String field) {
        byte first = reader.peek();
        if (isDoubleScheme(first)) {
            reader.readByte(field + " scheme");
            return reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length " + field);
        }
        if (reader.remainingSize() > SINGLE_KEY_HEX_CHARS
                && reader.peekAt(SINGLE_KEY_HEX_CHARS) != ';') {
            return reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length " + field);
        }
        return reader.hexBytes(SINGLE_KEY_HEX_CHARS, "single-length " + field);
    }

    /**
     * 解析 {@code ;<WrapScheme><LmkScheme><KcvType>} 后缀。
     * 省略后缀时默认单倍长 'Z' 与 16 Hex（8 字节）KCV；
     * 显式后缀中 KCV 类型 '0' 返回 16 Hex（8 字节），'1' 返回 6 Hex（3 字节）。
     */
    static KeySuffix readKeySuffix(FieldReader reader) {
        if (reader.remainingSize() == 0) {
            return new KeySuffix(MARKER_SINGLE_LENGTH, MARKER_SINGLE_LENGTH, KCV_LONG_BYTES);
        }
        reader.expect((byte) ';', "parameter suffix separator");
        byte wrapScheme = requireKeyScheme(reader.readByte("wrap key scheme"), "wrap key scheme");
        byte lmkScheme = requireKeyScheme(reader.readByte("LMK key scheme"), "LMK key scheme");
        if (keySizeFor(wrapScheme) != keySizeFor(lmkScheme)) {
            throw new CommandException("wrap key scheme and LMK key scheme lengths must match");
        }
        byte kcvMode = reader.readByte("KCV length mode");
        int kcvBytes = switch (kcvMode) {
            case '0' -> KCV_LONG_BYTES;
            case '1' -> KCV_SHORT_BYTES;
            default -> throw new CommandException("KCV length mode must be '0' or '1'");
        };
        requireNoTrailing(reader, "key generation");
        return new KeySuffix(wrapScheme, lmkScheme, kcvBytes);
    }

    record TypedKey(byte scheme, byte[] cipher) {
    }

    record KeySuffix(byte wrapScheme, byte lmkScheme, int kcvBytes) {
    }
}
