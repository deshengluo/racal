package lds.racal.config;

import lds.racal.protocol.FrameCodec;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 服务级配置。{@link #toString()} 隐藏主密钥取值。
 */
@ConfigurationProperties("hsm")
public class RacalProperties {

    /** 每轮请求读取和应答写入的时限。 */
    private Duration frameTimeout = Duration.ofSeconds(60);

    /** 可选报文头长度，默认 0。 */
    private int headLength;

    private int maxConnections = 4096;
    private int writeBufferHighBytes = 65536;

    /** 3 字符主密钥类型码到 32 个 hex 字符的映射。 */
    private Map<String, String> masterKeys = new LinkedHashMap<>();

    public Duration getFrameTimeout() {
        return frameTimeout;
    }

    public void setFrameTimeout(Duration frameTimeout) {
        if (frameTimeout == null || frameTimeout.isZero() || frameTimeout.isNegative()) {
            throw new IllegalArgumentException("hsm.frame-timeout must be positive");
        }
        this.frameTimeout = frameTimeout;
    }

    public int getHeadLength() {
        return headLength;
    }

    public void setHeadLength(int headLength) {
        if (headLength < 0 || headLength > FrameCodec.MAX_PAYLOAD_LENGTH - 4) {
            throw new IllegalArgumentException("hsm.head-length is outside the supported frame range");
        }
        this.headLength = headLength;
    }

    public int getMaxConnections() {
        return maxConnections;
    }

    public void setMaxConnections(int maxConnections) {
        if (maxConnections <= 0) {
            throw new IllegalArgumentException("hsm.max-connections must be positive");
        }
        this.maxConnections = maxConnections;
    }

    public int getWriteBufferHighBytes() {
        return writeBufferHighBytes;
    }

    public void setWriteBufferHighBytes(int writeBufferHighBytes) {
        if (writeBufferHighBytes < 1024) {
            throw new IllegalArgumentException("hsm.write-buffer-high-bytes must be at least 1024");
        }
        this.writeBufferHighBytes = writeBufferHighBytes;
    }

    public Map<String, String> getMasterKeys() {
        return masterKeys;
    }

    public void setMasterKeys(Map<String, String> masterKeys) {
        this.masterKeys = masterKeys == null ? new LinkedHashMap<>() : new LinkedHashMap<>(masterKeys);
    }

    @Override
    public String toString() {
        return "RacalProperties{frameTimeout=" + frameTimeout
                + ", headLength=" + headLength
                + ", masterKeys=[redacted]}";
    }
}
