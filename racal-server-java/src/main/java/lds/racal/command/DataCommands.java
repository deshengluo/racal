package lds.racal.command;

import lds.racal.crypto.RacalCrypto;
import lds.racal.protocol.CommandException;
import lds.racal.protocol.FieldReader;
import lds.racal.protocol.Hex;
import lds.racal.protocol.RequestFrame;
import lds.racal.trace.RequestTrace;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static lds.racal.command.CommandSupport.TypedKey;
import static lds.racal.command.CommandSupport.hex;
import static lds.racal.command.CommandSupport.join;
import static lds.racal.command.CommandSupport.readTypedKeyCipher;
import static lds.racal.command.CommandSupport.requireNoTrailing;

/**
 * 数据加解密指令：E0 / M0 / M2（均严格限定 00A ZEK 域）。
 */
public final class DataCommands {

    private static final String KEY_ZEK = "00A";

    private DataCommands() {
    }

    /** E0：DES/3DES ECB 数据加解密（ZEK 00A，项目兼容历史指令）。 */
    public static final class CryptDataDes implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public CryptDataDes(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            FieldReader reader = new FieldReader(request.body());
            reader.expect((byte) '0', "reserved flag");
            boolean direction = reader.modeEnabled("encryption direction");
            reader.expect((byte) '1', "reserved flag");
            reader.expect((byte) '0', "key type (ZEK only)");

            TypedKey typedKey = readTypedKeyCipher(reader, "ZEK cipher");
            boolean inputEncoding = reader.modeEnabled("input encoding");
            boolean outputEncoding = reader.modeEnabled("output encoding");
            boolean paddingMode = reader.modeEnabled("padding mode");
            String fillText = reader.text(4, "fill content");
            boolean fillMarker = reader.modeEnabled("fill length marker");
            int dataLength = reader.lengthHex(3, "data length");
            byte[] data = reader.data(dataLength, inputEncoding, "data");
            if (data.length != dataLength) {
                throw new CommandException("data length does not match the declared length");
            }
            requireNoTrailing(reader, "E0");

            byte[] zekLmk = deps.keys().keyByType(KEY_ZEK);
            byte[] key = RequestTrace.tripleDesDecrypt(zekLmk, typedKey.cipher());

            byte[] result = direction
                    ? decrypt(key, data, fillMarker)
                    : encrypt(key, data, dataLength, paddingMode, fillText, fillMarker);
            RequestTrace.debugf("racal.data",
                    "racal data command=E0 direction={} key_type=ZEK input_length={} output_length={} padding={}",
                    direction ? "decrypt" : "encrypt", data.length, result.length, paddingMode ? "on" : "off");

            byte[] outputFlag = new byte[]{(byte) (outputEncoding ? '1' : '0')};
            byte[] length = String.format("%03x", result.length)
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] encoded = outputEncoding ? hex(result) : result;
            return join(outputFlag, length, encoded);
        }

        private static byte[] encrypt(byte[] key, byte[] data, int dataLength,
                                      boolean forcePadding, String fillText, boolean appendPaddingSize) {
            ByteArrayOutputStream payload = new ByteArrayOutputStream();
            payload.writeBytes(data);
            int paddingSize = 0;

            if (dataLength % 8 != 0 || forcePadding) {
                paddingSize = 8 - dataLength % 8;
                byte[] fillBytes = Hex.decode(fillText, "fill content");
                if (fillBytes.length < 2) {
                    throw new CommandException("fill content must contain 2 bytes");
                }
                payload.write(fillBytes[0]);
                for (int i = 1; i < paddingSize; i++) {
                    payload.write(fillBytes[1]);
                }
            }

            byte[] encrypted = RequestTrace.desCrypt(key, payload.toByteArray(), true);
            if (appendPaddingSize && paddingSize > 0) {
                byte[] withSize = Arrays.copyOf(encrypted, encrypted.length + 1);
                withSize[encrypted.length] = (byte) paddingSize;
                return withSize;
            }
            return encrypted;
        }

        private static byte[] decrypt(byte[] key, byte[] data, boolean hasPaddingSize) {
            byte[] payload = data;
            int fillSize = 0;
            if (hasPaddingSize) {
                if (payload.length == 0) {
                    throw new CommandException("padding marker requires a trailing length byte");
                }
                fillSize = payload[payload.length - 1] & 0xFF;
                payload = Arrays.copyOf(payload, payload.length - 1);
            }

            byte[] decrypted = RequestTrace.desCrypt(key, payload, false);
            if (fillSize > decrypted.length) {
                throw new CommandException("fill length exceeds decrypted data");
            }
            return Arrays.copyOf(decrypted, decrypted.length - fillSize);
        }
    }

    private static byte[] handleBlockCrypt(RequestFrame request, CommandDeps deps, boolean encrypt, String cmdName) {
        FieldReader reader = new FieldReader(request.body());
        String modeFlag = reader.text(2, "mode flag");
        if (!"00".equals(modeFlag) && !"01".equals(modeFlag)) {
            throw new CommandException("mode flag must be '00' (ECB) or '01' (CBC)");
        }
        boolean inputHex = reader.modeEnabled("input format flag");
        boolean outputHex = reader.modeEnabled("output format flag");
        String keyType = reader.text(3, "key type");
        if (!KEY_ZEK.equals(keyType)) {
            throw new CommandException("data block command only permits ZEK ('00A')");
        }
        TypedKey typedKey = readTypedKeyCipher(reader, "ZEK cipher");
        boolean isCbc = "01".equals(modeFlag);
        byte[] iv = isCbc ? reader.hexBytes(16, "IV") : null;
        int msgLen = reader.lengthHex(4, "message length");
        byte[] data = reader.data(msgLen, inputHex, "message");
        requireNoTrailing(reader, cmdName);

        if (data.length == 0 || data.length % 8 != 0) {
            throw new CommandException("data block length must be a positive multiple of 8");
        }

        byte[] zekLmk = deps.keys().keyByType(KEY_ZEK);
        byte[] key = RequestTrace.tripleDesDecrypt(zekLmk, typedKey.cipher());

        byte[] outData;
        byte[] outIv = null;
        if (isCbc) {
            RacalCrypto.CbcResult cbc = RequestTrace.desCryptCbc(key, iv, data, encrypt);
            outData = cbc.data();
            outIv = cbc.outIv();
        } else {
            outData = RequestTrace.desCrypt(key, data, encrypt);
        }
        RequestTrace.debugf("racal.data",
                "racal data command={} mode={} direction={} key_type=ZEK input_length={} output_length={}",
                cmdName, isCbc ? "CBC" : "ECB", encrypt ? "encrypt" : "decrypt",
                data.length, outData.length);

        byte[] lenHex = String.format("%04x", outData.length).getBytes(StandardCharsets.US_ASCII);
        byte[] encoded = outputHex ? hex(outData) : outData;
        if (isCbc) {
            return join(hex(outIv), lenHex, encoded);
        }
        return join(lenHex, encoded);
    }

    /** M0：payShield 9000 标准数据块加密（ZEK 00A，ECB/CBC）。 */
    public static final class EncryptDataBlock implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public EncryptDataBlock(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            return handleBlockCrypt(request, deps, true, "M0");
        }
    }

    /** M2：payShield 9000 标准数据块解密（ZEK 00A，ECB/CBC）。 */
    public static final class DecryptDataBlock implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public DecryptDataBlock(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            return handleBlockCrypt(request, deps, false, "M2");
        }
    }
}
