package lds.racal.protocol;

/**
 * 两字节大端长度帧。长度只计负载，最大 32767。
 */
public final class FrameCodec {

    public static final int HEADER_LENGTH = 2;
    public static final int MAX_PAYLOAD_LENGTH = 32767;

    private FrameCodec() {
    }

    /** 给响应负载补上两字节大端长度；超长时抛出，由调用方关闭连接。 */
    public static byte[] encode(byte[] payload) throws ParseException {
        if (payload.length > MAX_PAYLOAD_LENGTH) {
            throw new ParseException("response-too-long");
        }
        byte[] frame = new byte[HEADER_LENGTH + payload.length];
        frame[0] = (byte) (payload.length >>> 8);
        frame[1] = (byte) payload.length;
        System.arraycopy(payload, 0, frame, HEADER_LENGTH, payload.length);
        return frame;
    }

    /** 解析长度前缀。负值（大于 32767）与不足两字节都拒绝。 */
    public static int decodeLength(byte[] header) throws ParseException {
        if (header.length != HEADER_LENGTH) {
            throw new ParseException("invalid-length-header");
        }
        int length = ((header[0] & 0xFF) << 8) | (header[1] & 0xFF);
        if (length > MAX_PAYLOAD_LENGTH) {
            throw new ParseException("invalid-frame-length");
        }
        return length;
    }
}
