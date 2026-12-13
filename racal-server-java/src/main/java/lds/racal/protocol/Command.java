package lds.racal.protocol;

/**
 * 一条指令只读取请求体并返回业务结果；状态码由分发器统一补齐。
 */
@FunctionalInterface
public interface Command {

    byte[] handle(RequestFrame request);
}
