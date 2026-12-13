package lds.racal.config;

/**
 * 新密钥生成源。生产实现使用 {@link java.security.SecureRandom}；
 * 测试可注入确定性序列。
 */
@FunctionalInterface
public interface KeySource {

    byte[] bytes(int size);
}
