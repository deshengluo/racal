package lds.racal.protocol;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * 顺序字段读取器，取代散落在指令中的固定偏移。
 * 越界、非法模式位和非法十六进制都抛 {@link CommandException}。
 *
 * <p>定长文本字段与原始字节字段分开处理；{@code hexBytes} 的参数是
 * ASCII 十六进制字符数，解码后的数据字节数为其一半。</p>
 */
public final class FieldReader {

    public static final byte CHAR_ZERO = '0';
    public static final byte CHAR_ONE = '1';

    private final byte[] body;
    private int offset;

    public FieldReader(byte[] body) {
        this.body = body;
    }

    public int offset() {
        return offset;
    }

    public int remainingSize() {
        return body.length - offset;
    }

    public byte[] remaining() {
        return Arrays.copyOfRange(body, offset, body.length);
    }

    public String remainingText() {
        return new String(body, offset, body.length - offset, StandardCharsets.US_ASCII);
    }

    private byte[] slice(int size, String field) {
        if (size < 0 || remainingSize() < size) {
            throw new CommandException("field " + field + " needs " + size
                    + " bytes but only " + remainingSize() + " remain");
        }
        byte[] out = Arrays.copyOfRange(body, offset, offset + size);
        offset += size;
        return out;
    }

    /** 读取定长原始字节。 */
    public byte[] bytes(int size, String field) {
        return slice(size, field);
    }

    /** 读取定长 ASCII 文本。 */
    public String text(int size, String field) {
        return new String(slice(size, field), StandardCharsets.US_ASCII);
    }

    /** 读取 size 个 ASCII 十六进制字符并解码。 */
    public byte[] hexBytes(int size, String field) {
        return Hex.decode(text(size, field), field);
    }

    public byte readByte(String field) {
        return slice(1, field)[0];
    }

    public byte peek() {
        if (remainingSize() == 0) {
            throw new CommandException("request body ended before a required field");
        }
        return body[offset];
    }

    public byte peekAt(int n) {
        if (n < 0 || remainingSize() <= n) {
            throw new CommandException("request body has no byte at offset " + n);
        }
        return body[offset + n];
    }

    /** 仅当下一个字节等于 marker 时消费它。 */
    public boolean optionalMarker(byte marker) {
        if (remainingSize() > 0 && body[offset] == marker) {
            offset++;
            return true;
        }
        return false;
    }

    /** 读取并校验 '0'/'1' 模式位。 */
    public byte mode(String field) {
        byte value = readByte(field);
        if (value != CHAR_ZERO && value != CHAR_ONE) {
            throw new CommandException("field " + field + " must be '0' or '1'");
        }
        return value;
    }

    public boolean modeEnabled(String field) {
        return mode(field) == CHAR_ONE;
    }

    /** 读取一个字节并要求等于 expected。 */
    public void expect(byte expected, String field) {
        byte value = readByte(field);
        if (value != expected) {
            throw new CommandException("field " + field + " has an unexpected value");
        }
    }

    /** 读取固定位数的 ASCII 十六进制长度字段，值域为 0 至 32767。 */
    public int lengthHex(int digits, String field) {
        String text = text(digits, field);
        long value;
        try {
            value = Long.parseLong(text, 16);
        } catch (NumberFormatException ex) {
            throw new CommandException("field " + field + " is not a valid hexadecimal length");
        }
        if (value < 0 || value > FrameCodec.MAX_PAYLOAD_LENGTH) {
            throw new CommandException("field " + field + " is outside the supported length range");
        }
        return (int) value;
    }

    /** 按输入进制读取 length 字节：hex 时读 2*length 个字符，否则读原始字节。 */
    public byte[] data(int length, boolean hexEncoded, String field) {
        if (length < 0) {
            throw new CommandException("field " + field + " has a negative length");
        }
        if (!hexEncoded) {
            return bytes(length, field);
        }
        return hexBytes(length * 2, field);
    }

    /** 把剩余全部内容当作 ASCII 十六进制解码。 */
    public byte[] remainingHexBytes(String field) {
        byte[] decoded = Hex.decode(remainingText(), field);
        offset = body.length;
        return decoded;
    }
}
