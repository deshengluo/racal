package lds.racal;

import lds.racal.command.CommandRegistry;
import lds.racal.config.KeySource;
import lds.racal.config.MasterKeyProvider;
import lds.racal.protocol.CommandDispatcher;
import lds.racal.protocol.CommandException;
import lds.racal.protocol.FrameCodec;
import lds.racal.protocol.ParseException;
import org.slf4j.LoggerFactory;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 测试共用合成主密钥与确定性密钥源。取值与任何真实客户分支无关。
 */
public final class TestSupport {

    public static final Map<String, String> SYNTHETIC_KEYS = Map.of(
            "000", "000102030405060708090a0b0c0d0e0f",
            "001", "101112131415161718191a1b1c1d1e1f",
            "002", "505152535455565758595a5b5c5d5e5f",
            "003", "202122232425262728292a2b2c2d2e2f",
            "008", "303132333435363738393a3b3c3d3e3f",
            "00A", "404142434445464748494a4b4c4d4e4f");

    private TestSupport() {
    }

    public static MasterKeyProvider keys() {
        Map<String, byte[]> decoded = new LinkedHashMap<>();
        SYNTHETIC_KEYS.forEach((type, value) -> decoded.put(type, hex(value)));
        return new MasterKeyProvider() {
            @Override
            public byte[] keyByType(String type) {
                byte[] key = decoded.get(type);
                if (key == null) {
                    throw new CommandException("unsupported master key type");
                }
                return key.clone();
            }
        };
    }

    public static CommandDispatcher dispatcher(int headLength) {
        return new CommandDispatcher(headLength,
                CommandRegistry.create(keys(), new DeterministicKeySource()),
                LoggerFactory.getLogger(CommandDispatcher.class));
    }

    public static byte[] hex(String text) {
        return java.util.HexFormat.of().parseHex(text);
    }

    public static String hex(byte[] data) {
        return java.util.HexFormat.of().formatHex(data);
    }

    public static byte[] frame(byte[] payload) {
        try {
            return FrameCodec.encode(payload);
        } catch (ParseException ex) {
            throw new AssertionError(ex);
        }
    }

    public static byte[] process(int headLength, String payload) {
        try {
            return dispatcher(headLength).dispatch(
                    payload.getBytes(java.nio.charset.StandardCharsets.US_ASCII), "test");
        } catch (ParseException ex) {
            throw new AssertionError(ex);
        }
    }

    /** 为每个测试生成可复现的密钥字节。 */
    public static final class DeterministicKeySource implements KeySource {
        private int n;

        @Override
        public byte[] bytes(int size) {
            byte[] key = new byte[size];
            for (int i = 0; i < key.length; i++) {
                key[i] = (byte) ((n * 73 + 41) % 256);
                n++;
            }
            return key;
        }
    }
}
