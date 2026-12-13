package lds.racal.protocol;

import java.util.HexFormat;

/**
 * 报文十六进制编解码。奇数长度或非法字符触发业务错误。
 * 错误消息不包含原始字段值。
 */
public final class Hex {

    private static final HexFormat LOWER = HexFormat.of();
    private static final HexFormat UPPER = HexFormat.of().withUpperCase();

    private Hex() {
    }

    public static byte[] decode(String text, String field) {
        try {
            return LOWER.parseHex(text);
        } catch (IllegalArgumentException ex) {
            throw new CommandException("field " + field + " is not valid hexadecimal");
        }
    }

    public static String encode(byte[] data) {
        return LOWER.formatHex(data);
    }

    public static String encodeUpper(byte[] data) {
        return UPPER.formatHex(data);
    }
}
