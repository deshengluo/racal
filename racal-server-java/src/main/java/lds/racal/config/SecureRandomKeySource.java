package lds.racal.config;

import java.security.SecureRandom;

/**
 * 生产环境的随机密钥源。
 */
public final class SecureRandomKeySource implements KeySource {

    private final SecureRandom random = new SecureRandom();

    @Override
    public byte[] bytes(int size) {
        if (size < 0) {
            throw new IllegalArgumentException("size must be nonnegative");
        }
        byte[] value = new byte[size];
        random.nextBytes(value);
        return value;
    }
}
