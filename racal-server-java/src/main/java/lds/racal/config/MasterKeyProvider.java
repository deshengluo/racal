package lds.racal.config;

/**
 * 按请求把报文中的 3 字符类型码映射到主密钥。
 */
@FunctionalInterface
public interface MasterKeyProvider {

    /**
     * @param type 报文中的主密钥类型码，例如 {@code 000}、{@code 00A}
     * @return 长度为 16 字节的主密钥副本
     * @throws lds.racal.protocol.CommandException 类型码不受支持时
     */
    byte[] keyByType(String type);
}
