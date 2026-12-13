package lds.racal.command;

import lds.racal.config.MasterKeyProvider;
import lds.racal.crypto.RacalCrypto;
import lds.racal.protocol.CommandException;
import lds.racal.protocol.FieldReader;
import lds.racal.protocol.Hex;
import lds.racal.trace.RequestTrace;
import lds.racal.protocol.RequestFrame;

import static lds.racal.command.CommandSupport.DOUBLE_KEY_HEX_CHARS;
import static lds.racal.command.CommandSupport.KCV_SHORT_BYTES;
import static lds.racal.command.CommandSupport.SINGLE_KEY_HEX_CHARS;
import static lds.racal.command.CommandSupport.TypedKey;
import static lds.racal.command.CommandSupport.hex;
import static lds.racal.command.CommandSupport.isDoubleScheme;
import static lds.racal.command.CommandSupport.join;
import static lds.racal.command.CommandSupport.keySizeFor;
import static lds.racal.command.CommandSupport.readKeySuffix;
import static lds.racal.command.CommandSupport.readTypedKeyCipher;
import static lds.racal.command.CommandSupport.readWrapKeyCipher;
import static lds.racal.command.CommandSupport.requireKeyScheme;
import static lds.racal.command.CommandSupport.requireNoTrailing;
import static lds.racal.command.CommandSupport.schemePrefix;

/**
 * 3DES 体系的密钥管理指令：A0 / A6 / A8 / IA / FI / HC / HA。
 */
public final class KeygenDesCommands {

    static final String KEY_ZMK = "000";
    static final String KEY_ZPK = "001";
    static final String KEY_TMK = "002";
    static final String KEY_TAK = "003";
    static final String KEY_ZAK = "008";
    static final String KEY_ZEK = "00A";

    private KeygenDesCommands() {
    }

    private static byte[] generateAndWrapUnderParent(
            CommandDeps deps,
            String command,
            String parentLmkType,
            String targetLmkType,
            byte[] parentCipher,
            CommandSupport.KeySuffix suffix) {
        MasterKeyProvider keys = deps.keys();
        byte[] parentLmk = keys.keyByType(parentLmkType);
        byte[] targetLmk = keys.keyByType(targetLmkType);
        byte[] parentKey = RequestTrace.tripleDesDecrypt(parentLmk, parentCipher);

        byte[] key = deps.random().bytes(keySizeFor(suffix.lmkScheme()));
        byte[] keyUnderParent = RequestTrace.desCrypt(parentKey, key, true);
        byte[] keyUnderTargetLmk = RequestTrace.tripleDesEncrypt(targetLmk, key);
        byte[] kcv = RacalCrypto.checkValue(key, suffix.kcvBytes());
        RequestTrace.debugf("racal.keygen",
                "racal keygen command={} parent={} target={} scheme={} key_length={} key_hex={} kcv_hex={}",
                command, parentLmkType, targetLmkType, (char) suffix.lmkScheme(), key.length,
                Hex.encode(key), Hex.encode(kcv));

        return join(
                schemePrefix(suffix.wrapScheme()),
                hex(keyUnderParent),
                schemePrefix(suffix.lmkScheme()),
                hex(keyUnderTargetLmk),
                hex(kcv));
    }

    /** A0：生成 DES/3DES 工作密钥（支持 LMK 000–00A 域及可选 ZMK/TMK 保护输出，6 Hex KCV）。 */
    public static final class GenerateDesKey implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public GenerateDesKey(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            boolean withWrap = reader.modeEnabled("whether to output ZMK/TMK cipher");
            String keyType = reader.text(3, "key type");
            byte[] targetLmk = deps.keys().keyByType(keyType);
            byte lmkScheme = requireKeyScheme(reader.readByte("key scheme (LMK)"), "key scheme (LMK)");
            int keySize = keySizeFor(lmkScheme);

            byte[] wrapLmk = null;
            byte[] wrapCipher = null;
            byte wrapScheme = lmkScheme;
            if (withWrap) {
                if (reader.peek() == ';') {
                    reader.expect((byte) ';', "delimiter");
                    byte wrapFlag = reader.readByte("ZMK/TMK flag");
                    String wrapType = switch (wrapFlag) {
                        case '0' -> KEY_ZMK;
                        case '1' -> KEY_TMK;
                        default -> throw new CommandException("ZMK/TMK flag must be '0' or '1'");
                    };
                    wrapLmk = deps.keys().keyByType(wrapType);
                    byte first = reader.peek();
                    if (isDoubleScheme(first)) {
                        reader.readByte("wrap key scheme");
                        wrapCipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK/TMK cipher");
                    } else if (reader.remainingSize() == DOUBLE_KEY_HEX_CHARS + 1) {
                        wrapCipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK/TMK cipher");
                    } else {
                        wrapCipher = reader.hexBytes(SINGLE_KEY_HEX_CHARS, "single-length ZMK/TMK cipher");
                    }
                    wrapScheme = requireKeyScheme(reader.readByte("key scheme (ZMK/TMK)"), "key scheme (ZMK/TMK)");
                    if (keySizeFor(wrapScheme) != keySize) {
                        throw new CommandException("key scheme (ZMK/TMK) length must match LMK scheme");
                    }
                } else {
                    wrapLmk = deps.keys().keyByType(KEY_ZMK);
                    byte first = reader.peek();
                    if (isDoubleScheme(first)) {
                        reader.readByte("ZMK scheme");
                        wrapCipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK cipher");
                    } else if (reader.remainingSize() == DOUBLE_KEY_HEX_CHARS) {
                        wrapCipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK cipher");
                    } else {
                        wrapCipher = reader.hexBytes(SINGLE_KEY_HEX_CHARS, "single-length ZMK cipher");
                    }
                }
            }
            requireNoTrailing(reader, "A0");

            byte[] key = deps.random().bytes(keySize);
            byte[] keyUnderLmk = RequestTrace.tripleDesEncrypt(targetLmk, key);
            byte[] kcv = RacalCrypto.checkValue(key, KCV_SHORT_BYTES);
            RequestTrace.debugf("racal.keygen",
                    "racal keygen command=A0 target={} scheme={} key_length={} key_hex={} kcv_hex={}",
                    keyType, (char) lmkScheme, key.length, Hex.encode(key), Hex.encode(kcv));

            if (!withWrap) {
                return join(schemePrefix(lmkScheme), hex(keyUnderLmk), hex(kcv));
            }
            byte[] wrapKey = RequestTrace.tripleDesDecrypt(wrapLmk, wrapCipher);
            byte[] keyUnderWrap = RequestTrace.desCrypt(wrapKey, key, true);
            return join(
                    schemePrefix(lmkScheme),
                    hex(keyUnderLmk),
                    schemePrefix(wrapScheme),
                    hex(keyUnderWrap),
                    hex(kcv));
        }
    }

    /** A6：把 ZMK 保护的密钥导入到目标 LMK（6 Hex KCV）。 */
    public static final class ImportKeyUnderZmk implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public ImportKeyUnderZmk(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            String keyType = reader.text(3, "target LMK type");
            MasterKeyProvider keys = deps.keys();
            byte[] targetLmk = keys.keyByType(keyType);
            byte[] lmk = keys.keyByType(KEY_ZMK);

            TypedKey zmkTyped = readTypedKeyCipher(reader, "ZMK cipher");
            TypedKey workTyped = readTypedKeyCipher(reader, "working key cipher");
            byte lmkScheme = requireKeyScheme(reader.readByte("key scheme (LMK)"), "key scheme (LMK)");
            if (keySizeFor(lmkScheme) != workTyped.cipher().length) {
                throw new CommandException("key scheme (LMK) does not match imported key length");
            }
            requireNoTrailing(reader, "A6");

            byte[] zmk = RequestTrace.tripleDesDecrypt(lmk, zmkTyped.cipher());
            byte[] workKey = RequestTrace.desCrypt(zmk, workTyped.cipher(), false);
            byte[] encrypted = RequestTrace.tripleDesEncrypt(targetLmk, workKey);
            byte[] kcv = RacalCrypto.checkValue(workKey, KCV_SHORT_BYTES);
            RequestTrace.debugf("racal.keygen",
                    "racal keygen command=A6 target={} key_length={} key_hex={} kcv_hex={}",
                    keyType, workKey.length, Hex.encode(workKey), Hex.encode(kcv));

            return join(schemePrefix(lmkScheme), hex(encrypted), hex(kcv));
        }
    }

    /** A8：把目标 LMK 保护的工作密钥导出到 ZMK 下（6 Hex KCV）。 */
    public static final class ExportKeyUnderZmk implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public ExportKeyUnderZmk(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            String keyType = reader.text(3, "source LMK type");
            MasterKeyProvider keys = deps.keys();
            byte[] sourceLmk = keys.keyByType(keyType);
            byte[] lmk = keys.keyByType(KEY_ZMK);

            TypedKey zmkTyped = readTypedKeyCipher(reader, "ZMK cipher");
            TypedKey workTyped = readTypedKeyCipher(reader, "working key cipher");
            byte zmkScheme = requireKeyScheme(reader.readByte("key scheme (ZMK)"), "key scheme (ZMK)");
            if (keySizeFor(zmkScheme) != workTyped.cipher().length) {
                throw new CommandException("key scheme (ZMK) does not match exported key length");
            }
            requireNoTrailing(reader, "A8");

            byte[] zmk = RequestTrace.tripleDesDecrypt(lmk, zmkTyped.cipher());
            byte[] workKey = RequestTrace.tripleDesDecrypt(sourceLmk, workTyped.cipher());
            byte[] exported = RequestTrace.desCrypt(zmk, workKey, true);
            byte[] kcv = RacalCrypto.checkValue(workKey, KCV_SHORT_BYTES);
            RequestTrace.debugf("racal.keygen",
                    "racal keygen command=A8 source={} key_length={} key_hex={} kcv_hex={}",
                    keyType, workKey.length, Hex.encode(workKey), Hex.encode(kcv));

            return join(schemePrefix(zmkScheme), hex(exported), hex(kcv));
        }
    }

    /** IA：生成 ZPK（ZMK 000 + ZPK LMK 001）。 */
    public static final class GenerateZpk implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public GenerateZpk(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            byte[] zmkCipher = readWrapKeyCipher(reader, "ZMK cipher");
            CommandSupport.KeySuffix suffix = readKeySuffix(reader);
            return generateAndWrapUnderParent(deps, "IA", KEY_ZMK, KEY_ZPK, zmkCipher, suffix);
        }
    }

    /** FI：按用途生成 ZEK（00A）或 ZAK（008）。 */
    public static final class GenerateZekZak implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public GenerateZekZak(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            boolean usage = reader.modeEnabled("key usage");
            byte[] zmkCipher = readWrapKeyCipher(reader, "ZMK cipher");
            CommandSupport.KeySuffix suffix = readKeySuffix(reader);
            String usageCode = usage ? KEY_ZAK : KEY_ZEK;
            return generateAndWrapUnderParent(deps, "FI", KEY_ZMK, usageCode, zmkCipher, suffix);
        }
    }

    /** HC：在当前 TMK（002）下生成子 TMK / TPK / PVK（002）。 */
    public static final class GenerateTmkTpkPvk implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public GenerateTmkTpkPvk(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            byte[] tmkCipher = readWrapKeyCipher(reader, "TMK cipher");
            CommandSupport.KeySuffix suffix = readKeySuffix(reader);
            return generateAndWrapUnderParent(deps, "HC", KEY_TMK, KEY_TMK, tmkCipher, suffix);
        }
    }

    /** HA：在当前 TMK（002）下生成 TAK（003）。 */
    public static final class GenerateTak implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public GenerateTak(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            byte[] tmkCipher = readWrapKeyCipher(reader, "TMK cipher");
            CommandSupport.KeySuffix suffix = readKeySuffix(reader);
            return generateAndWrapUnderParent(deps, "HA", KEY_TMK, KEY_TAK, tmkCipher, suffix);
        }
    }
}
