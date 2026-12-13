package lds.racal.config;

import lds.racal.protocol.CommandException;

import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 启动时校验六个主密钥，请求处理期间按类型查表。
 */
public final class ConfiguredMasterKeyProvider implements MasterKeyProvider {

    /** 必配主密钥类型。请求使用其他类型时返回状态 15。 */
    public static final List<String> REQUIRED_TYPES = List.of("000", "001", "002", "003", "008", "00A");

    private static final int KEY_HEX_LENGTH = 32;
    private static final HexFormat HEX = HexFormat.of();

    private final Map<String, byte[]> keys;

    public ConfiguredMasterKeyProvider(Map<String, String> configured) {
        Map<String, String> source = configured == null ? Map.of() : configured;
        Map<String, byte[]> loaded = new LinkedHashMap<>();
        for (String type : REQUIRED_TYPES) {
            loaded.put(type, parseRequired(source, type));
        }
        this.keys = Map.copyOf(loaded);
    }

    private static byte[] parseRequired(Map<String, String> configured, String type) {
        String value = configured.get(type);
        if (value == null) {
            value = configured.get(type.toUpperCase(Locale.ROOT));
        }
        if (value == null || value.length() != KEY_HEX_LENGTH) {
            throw new IllegalStateException(
                    "hsm.master-keys." + type + " must be exactly " + KEY_HEX_LENGTH + " hex characters");
        }
        byte[] decoded;
        try {
            decoded = HEX.parseHex(value);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(
                    "hsm.master-keys." + type + " must contain only hexadecimal characters");
        }
        if (decoded.length != 16) {
            throw new IllegalStateException("hsm.master-keys." + type + " must decode to 16 bytes");
        }
        return decoded;
    }

    @Override
    public byte[] keyByType(String type) {
        byte[] key = keys.get(type);
        if (key == null) {
            throw new CommandException("unsupported master key type");
        }
        return key.clone();
    }
}
