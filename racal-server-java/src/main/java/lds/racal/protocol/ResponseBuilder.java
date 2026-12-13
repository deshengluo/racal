package lds.racal.protocol;

import java.util.Arrays;

/**
 * 统一组装 {@code [head][响应码][状态码][结果]}。
 * 指令层只返回业务结果；成功补 {@code 00}，任何错误补 {@code 15}。
 */
public final class ResponseBuilder {

    public static final String STATUS_OK = "00";
    public static final String STATUS_ERROR = "15";

    private ResponseBuilder() {
    }

    public static byte[] build(RequestFrame request, byte[] result, boolean error) {
        int headLength = request.head().length;
        int resultLength = error || result == null ? 0 : result.length;
        byte[] response = Arrays.copyOf(request.head(), headLength + 4 + resultLength);
        System.arraycopy(request.responseCode(), 0, response, headLength, 2);
        String status = error ? STATUS_ERROR : STATUS_OK;
        response[headLength + 2] = (byte) status.charAt(0);
        response[headLength + 3] = (byte) status.charAt(1);
        if (resultLength != 0) {
            System.arraycopy(result, 0, response, headLength + 4, resultLength);
        }
        return response;
    }
}
