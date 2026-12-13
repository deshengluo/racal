package lds.racal.protocol;

import java.nio.charset.StandardCharsets;

/**
 * 一条已解析的请求。body 不含两字节命令码，head 会原样回显到响应。
 */
public record RequestFrame(byte[] code, byte[] responseCode, byte[] head, byte[] body) {

    public static final int COMMAND_CODE_SIZE = 2;

    /**
     * 拆分 {@code [head][2 字节命令码][请求体]} 并生成响应码。
     * 响应码沿用 Racal 约定：第二字节加一（按字节取模）。
     */
    public static RequestFrame parse(byte[] payload, int headLength) throws ParseException {
        if (headLength < 0) {
            throw new ParseException("invalid-head-length");
        }
        if (headLength > payload.length - COMMAND_CODE_SIZE) {
            throw new ParseException("payload-shorter-than-head-and-command");
        }

        int minimum = headLength + COMMAND_CODE_SIZE;
        byte[] head = new byte[headLength];
        System.arraycopy(payload, 0, head, 0, headLength);

        byte[] code = new byte[COMMAND_CODE_SIZE];
        System.arraycopy(payload, headLength, code, 0, COMMAND_CODE_SIZE);

        byte[] responseCode = new byte[]{code[0], (byte) (code[1] + 1)};

        byte[] body = new byte[payload.length - minimum];
        System.arraycopy(payload, minimum, body, 0, body.length);

        return new RequestFrame(code, responseCode, head, body);
    }

    public String codeText() {
        return new String(code, StandardCharsets.US_ASCII);
    }
}
