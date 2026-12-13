package lds.racal.protocol;

/**
 * 请求无法形成一次可应答交互时抛出：长度非法、载荷不足、响应超长等。
 * 传输层收到该异常会关闭当前连接，不写响应。
 */
public class ParseException extends Exception {

    private final String category;

    public ParseException(String category) {
        super(category);
        this.category = category;
    }

    public String category() {
        return category;
    }
}
