package lds.racal.protocol;

/**
 * 指令字段、算法或密钥错误。错误在业务层抛出，由分发器统一转成状态码 {@code 15}。
 * 消息只包含字段名与类别，不包含报文内容。
 */
public class CommandException extends RuntimeException {

    public CommandException(String message) {
        super(message);
    }
}
