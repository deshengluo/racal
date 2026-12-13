package lds.racal.command;

import lds.racal.crypto.RacalCrypto;
import lds.racal.protocol.CommandException;
import lds.racal.protocol.FieldReader;
import lds.racal.protocol.Hex;
import lds.racal.trace.RequestTrace;
import lds.racal.protocol.RequestFrame;

import java.util.Arrays;

import static lds.racal.command.CommandSupport.DOUBLE_KEY_HEX_CHARS;
import static lds.racal.command.CommandSupport.SINGLE_KEY_HEX_CHARS;
import static lds.racal.command.CommandSupport.TypedKey;
import static lds.racal.command.CommandSupport.isDoubleScheme;
import static lds.racal.command.CommandSupport.readTypedKeyCipher;
import static lds.racal.command.CommandSupport.requireNoTrailing;
import static lds.racal.command.CommandSupport.upperHex;

/**
 * MAC 指令：MS / M6 / M8。
 */
public final class MacCommands {

    private static final String KEY_TAK = "003";
    private static final String KEY_ZAK = "008";

    private MacCommands() {
    }

    private static byte[] padZeroTo8(byte[] data, boolean allowEmptyAs8Bytes) {
        if (data.length == 0) {
            return allowEmptyAs8Bytes ? new byte[8] : new byte[0];
        }
        int rem = data.length % 8;
        if (rem == 0) {
            return data;
        }
        return Arrays.copyOf(data, data.length + (8 - rem));
    }

    private static byte[] padIsoMethod2(byte[] data) {
        int total = data.length + 1;
        int rem = total % 8;
        int paddedLen = rem == 0 ? total : total + (8 - rem);
        byte[] padded = Arrays.copyOf(data, paddedLen);
        padded[data.length] = (byte) 0x80;
        return padded;
    }

    private static byte[] computeStandardMac(
            byte modeFlag,
            byte macAlg,
            byte paddingMethod,
            byte[] key,
            byte[] iv,
            byte[] message) {
        if ((modeFlag == '1' || modeFlag == '2') && paddingMethod != '0') {
            throw new CommandException("intermediate MAC blocks must use padding method '0'");
        }
        if (macAlg == '3' && key.length != 16) {
            throw new CommandException("MAC algorithm '3' requires a double-length key");
        }
        byte[] padded = switch (paddingMethod) {
            case '0' -> {
                if (message.length == 0 || message.length % 8 != 0) {
                    throw new CommandException("MAC message length must be a positive multiple of 8");
                }
                yield message;
            }
            case '1' -> padZeroTo8(message, true);
            case '2' -> padIsoMethod2(message);
            default -> throw new CommandException("unsupported MAC padding method");
        };

        if (macAlg == '1') {
            if (key.length == 8) {
                return RequestTrace.desCbcMacWithIv(key, iv, padded);
            }
            return RequestTrace.tripleDesCbcMacWithIv(key, iv, padded);
        }
        if (macAlg == '3') {
            byte[] k1 = Arrays.copyOfRange(key, 0, 8);
            byte[] k2 = Arrays.copyOfRange(key, 8, 16);
            byte[] state = RequestTrace.desCbcMacWithIv(k1, iv, padded);
            if (modeFlag == '0' || modeFlag == '3') {
                byte[] intermediate = RequestTrace.desDecrypt(k2, state);
                state = RequestTrace.desEncrypt(k1, intermediate);
            }
            return state;
        }
        throw new CommandException("unsupported MAC algorithm");
    }

    /** MS：单倍长 DES CBC-MAC / 双倍长 ANSI X9.19 Retail MAC（支持分块 '0'–'3'）。 */
    public static final class GenerateDesMac implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public GenerateDesMac(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            byte blockNum = reader.readByte("message block number");
            if (blockNum < '0' || blockNum > '3') {
                throw new CommandException("message block number must be '0', '1', '2', or '3'");
            }
            boolean masterType = reader.modeEnabled("master key type");
            boolean keyLength = reader.modeEnabled("working key length");
            boolean dataEncoding = reader.modeEnabled("input encoding");

            byte[] keyCipher;
            if (keyLength) {
                byte first = reader.peek();
                if (isDoubleScheme(first)) {
                    reader.readByte("working key scheme");
                }
                keyCipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length working key cipher");
            } else {
                keyCipher = reader.hexBytes(SINGLE_KEY_HEX_CHARS, "single-length working key cipher");
            }

            byte[] iv = (blockNum == '2' || blockNum == '3')
                    ? reader.hexBytes(16, "IV")
                    : new byte[8];

            int dataLength = reader.lengthHex(4, "data length");
            byte[] data = reader.data(dataLength, dataEncoding, "MAC data");
            requireNoTrailing(reader, "MS");

            byte[] padded;
            if (blockNum == '1' || blockNum == '2') {
                if (data.length == 0 || data.length % 8 != 0) {
                    throw new CommandException("MAC block length must be a positive multiple of 8");
                }
                padded = data;
            } else {
                if (data.length == 0) {
                    throw new CommandException("MAC data cannot be empty");
                }
                padded = padZeroTo8(data, false);
            }

            String code = masterType ? KEY_ZAK : KEY_TAK;
            byte[] master = deps.keys().keyByType(code);
            byte[] key = RequestTrace.tripleDesDecrypt(master, keyCipher);
            if (keyLength && key.length < 16) {
                throw new CommandException("double-length MAC requires a 16-byte working key");
            }

            byte[] mac;
            if (keyLength) {
                byte[] k1 = Arrays.copyOfRange(key, 0, 8);
                byte[] k2 = Arrays.copyOfRange(key, 8, 16);
                mac = RequestTrace.desCbcMacWithIv(k1, iv, padded);
                if (blockNum == '0' || blockNum == '3') {
                    byte[] intermediate = RequestTrace.desDecrypt(k2, mac);
                    mac = RequestTrace.desEncrypt(k1, intermediate);
                }
            } else {
                mac = RequestTrace.desCbcMacWithIv(key, iv, padded);
            }
            RequestTrace.debugf("racal.mac",
                    "racal mac command=MS block={} master_type={} key_length={} alg={} input_length={} mac_hex={}",
                    (char) blockNum, masterType ? "ZAK" : "TAK", keyLength ? "double" : "single",
                    keyLength ? "ANSI-X9.19" : "DES-CBC-MAC", padded.length, Hex.encodeUpper(mac));
            return upperHex(mac);
        }
    }

    /** M6：通用标准 MAC 生成（payShield 9000 ISO 9797-1 Alg 1 / Alg 3，TAK 003 / ZAK 008）。 */
    public static final class GenerateMac implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public GenerateMac(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            byte modeFlag = reader.readByte("mode flag");
            if (modeFlag < '0' || modeFlag > '3') {
                throw new CommandException("mode flag must be '0', '1', '2', or '3'");
            }
            boolean inputHex = reader.modeEnabled("input format flag");
            boolean halfMac = reader.modeEnabled("MAC size");
            byte macAlg = reader.readByte("MAC algorithm");
            byte paddingMethod = reader.readByte("padding method");
            String keyType = reader.text(3, "key type");
            if (!KEY_TAK.equals(keyType) && !KEY_ZAK.equals(keyType)) {
                throw new CommandException("MAC key type must be '003' or '008'");
            }
            TypedKey typedKey = readTypedKeyCipher(reader, "MAC key cipher");
            byte[] iv = (modeFlag == '2' || modeFlag == '3')
                    ? reader.hexBytes(16, "IV")
                    : new byte[8];
            int msgLen = reader.lengthHex(4, "message length");
            byte[] msg = reader.data(msgLen, inputHex, "message");
            requireNoTrailing(reader, "M6");

            byte[] master = deps.keys().keyByType(keyType);
            byte[] key = RequestTrace.tripleDesDecrypt(master, typedKey.cipher());
            byte[] fullMac = computeStandardMac(modeFlag, macAlg, paddingMethod, key, iv, msg);
            RequestTrace.debugf("racal.mac",
                    "racal mac command=M6 mode={} alg={} padding={} key_type={} input_length={} mac_hex={}",
                    (char) modeFlag, macAlg == '3' ? "ANSI-X9.19" : "DES-CBC-MAC",
                    (char) paddingMethod, keyType, msg.length, Hex.encodeUpper(fullMac));

            if (modeFlag == '1' || modeFlag == '2') {
                return upperHex(fullMac);
            }
            int outSize = halfMac ? 4 : 8;
            return upperHex(Arrays.copyOf(fullMac, outSize));
        }
    }

    /** M8：通用标准 MAC 校验（payShield 9000 ISO 9797-1 Alg 1 / Alg 3，TAK 003 / ZAK 008）。 */
    public static final class VerifyMac implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public VerifyMac(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            byte modeFlag = reader.readByte("mode flag");
            if (modeFlag != '0' && modeFlag != '3') {
                throw new CommandException("M8 verify MAC mode flag must be '0' or '3'");
            }
            boolean inputHex = reader.modeEnabled("input format flag");
            boolean halfMac = reader.modeEnabled("MAC size");
            byte macAlg = reader.readByte("MAC algorithm");
            byte paddingMethod = reader.readByte("padding method");
            String keyType = reader.text(3, "key type");
            if (!KEY_TAK.equals(keyType) && !KEY_ZAK.equals(keyType)) {
                throw new CommandException("MAC key type must be '003' or '008'");
            }
            TypedKey typedKey = readTypedKeyCipher(reader, "MAC key cipher");
            byte[] iv = (modeFlag == '3')
                    ? reader.hexBytes(16, "IV")
                    : new byte[8];
            int msgLen = reader.lengthHex(4, "message length");
            byte[] msg = reader.data(msgLen, inputHex, "message");
            int macBytes = halfMac ? 4 : 8;
            byte[] expectedMac = reader.hexBytes(macBytes * 2, "MAC");
            requireNoTrailing(reader, "M8");

            byte[] master = deps.keys().keyByType(keyType);
            byte[] key = RequestTrace.tripleDesDecrypt(master, typedKey.cipher());
            byte[] fullMac = computeStandardMac(modeFlag, macAlg, paddingMethod, key, iv, msg);
            byte[] actualMac = Arrays.copyOf(fullMac, macBytes);
            boolean matches = RacalCrypto.constantTimeEquals(actualMac, expectedMac);
            RequestTrace.debugf("racal.mac",
                    "racal mac command=M8 mode={} alg={} padding={} key_type={} input_length={} mac_hex={} expected_hex={} result={}",
                    (char) modeFlag, macAlg == '3' ? "ANSI-X9.19" : "DES-CBC-MAC",
                    (char) paddingMethod, keyType, msg.length,
                    Hex.encodeUpper(actualMac), Hex.encodeUpper(expectedMac), matches ? "ok" : "fail");

            if (!matches) {
                throw new CommandException("MAC verification failed");
            }
            return new byte[0];
        }
    }
}
