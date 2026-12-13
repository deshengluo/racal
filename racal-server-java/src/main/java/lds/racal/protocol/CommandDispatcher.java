package lds.racal.protocol;

import lds.racal.trace.RequestTrace;
import org.slf4j.Logger;

import java.util.Map;

/**
 * 请求 payload 到响应 payload 的唯一入口。
 *
 * <p>无法拆解请求或响应超长时抛 {@link ParseException}，由传输层关闭连接；
 * 未知指令、字段错误和算法错误统一返回状态码 {@code 15} 并保持连接。</p>
 *
 * @author luodesheng 308189510@qq.com
 * @since 2026-12-04
 */
public final class CommandDispatcher {

    private final int headLength;
    private final Map<String, Command> commands;
    private final Logger logger;

    public CommandDispatcher(int headLength, Map<String, Command> commands, Logger logger) {
        if (headLength < 0) {
            throw new IllegalArgumentException("headLength must be nonnegative");
        }
        this.headLength = headLength;
        this.commands = Map.copyOf(commands);
        this.logger = logger;
    }

    public int headLength() {
        return headLength;
    }

    /**
     * @return 不含两字节帧长度的响应 payload
     */
    public byte[] dispatch(byte[] payload, String connectionId) throws ParseException {
        // DEBUG 轨迹包含完整报文、密钥和明文，只能在隔离联调环境启用。
        boolean debugEnabled = logger.isDebugEnabled();
        String safeCode = debugEnabled ? safeCode(payload) : null;
        RequestFrame request;
        try {
            request = RequestFrame.parse(payload, headLength);
        } catch (ParseException ex) {
            if (debugEnabled) {
                logger.debug("racal request connection={} code={} length={} outcome=close category={} {}",
                        connectionId, safeCode, payload.length, ex.category(), RequestTrace.formatDataField(payload));
            }
            throw ex;
        }
        if (debugEnabled) {
            logger.debug("racal request connection={} code={} length={} {}",
                    connectionId, safeCode, payload.length, RequestTrace.formatDataField(payload));
        }

        Command command = commands.get(request.codeText());
        byte[] result = null;
        String errorCategory = "unsupported-command";
        if (command != null) {
            RequestTrace.begin();
            try {
                result = command.handle(request);
                errorCategory = null;
            } catch (RuntimeException ex) {
                errorCategory = classify(ex);
            } finally {
                RequestTrace.end();
            }
        }

        byte[] response = ResponseBuilder.build(request, result, errorCategory != null);
        if (response.length > FrameCodec.MAX_PAYLOAD_LENGTH) {
            if (debugEnabled) {
                logger.debug("racal request connection={} code={} length={} outcome=close category=response-too-long",
                        connectionId, safeCode, payload.length);
            }
            throw new ParseException("response-too-long");
        }

        if (debugEnabled) {
            String respCode = safeBytes(request.responseCode());
            String responseField = RequestTrace.formatDataField(response);
            if (errorCategory != null) {
                logger.debug("racal response connection={} code={} status=15 outcome=error category={} length={} {}",
                        connectionId, respCode, errorCategory, response.length, responseField);
            } else {
                logger.debug("racal response connection={} code={} status=00 outcome=ok length={} {}",
                        connectionId, respCode, response.length, responseField);
            }
        }
        return response;
    }

    private String safeCode(byte[] payload) {
        int start = headLength;
        if (start > payload.length - RequestFrame.COMMAND_CODE_SIZE) {
            return "";
        }
        return safeBytes(payload, start, RequestFrame.COMMAND_CODE_SIZE);
    }

    private static String safeBytes(byte[] data) {
        return safeBytes(data, 0, data.length);
    }

    private static String safeBytes(byte[] data, int offset, int length) {
        StringBuilder text = new StringBuilder(length);
        for (int i = offset; i < offset + length; i++) {
            int value = data[i] & 0xFF;
            text.append(value >= 0x20 && value <= 0x7E ? (char) value : '.');
        }
        return text.toString();
    }

    private static String classify(Throwable failure) {
        if (failure instanceof CommandException) {
            String message = failure.getMessage();
            if (message != null && message.startsWith("field ")) {
                return "field-or-algorithm";
            }
            return "command-error";
        }
        return failure.getClass().getSimpleName();
    }
}
