package lds.racal.command;

import lds.racal.protocol.CommandException;
import lds.racal.protocol.FieldReader;
import lds.racal.protocol.Hex;
import lds.racal.protocol.RequestFrame;
import lds.racal.trace.RequestTrace;

import java.nio.charset.StandardCharsets;

import static lds.racal.command.CommandSupport.TypedKey;
import static lds.racal.command.CommandSupport.hex;
import static lds.racal.command.CommandSupport.readTypedKeyCipher;
import static lds.racal.command.CommandSupport.requireNoTrailing;

/**
 * PIN Block 转换指令：CA / CC。
 */
public final class PinCommands {

    private static final String KEY_ZPK = "001";
    private static final String KEY_TMK = "002";
    private static final String FORMAT_ISO_0 = "01";
    private static final String FORMAT_ISO_1 = "05";

    private PinCommands() {
    }

    private static byte[] parseDecimalPanBlock(String panText) {
        if (panText.length() != 12) {
            throw new CommandException("account number must be 12 digits");
        }
        for (int i = 0; i < panText.length(); i++) {
            char ch = panText.charAt(i);
            if (ch < '0' || ch > '9') {
                throw new CommandException("account number must contain only decimal digits");
            }
        }
        return Hex.decode("0000" + panText, "PAN block");
    }

    private static int parseMaxPinLength(String text) {
        if (text.length() != 2 || text.charAt(0) < '0' || text.charAt(0) > '9'
                || text.charAt(1) < '0' || text.charAt(1) > '9') {
            throw new CommandException("maximum PIN length must be 2 digits");
        }
        int maxLen = Integer.parseInt(text);
        if (maxLen < 4 || maxLen > 12) {
            throw new CommandException("maximum PIN length must be between 04 and 12");
        }
        return maxLen;
    }

    private static String requirePinFormat(String format, String field) {
        if (!FORMAT_ISO_0.equals(format) && !FORMAT_ISO_1.equals(format)) {
            throw new CommandException("unsupported " + field + ": expected '01' or '05'");
        }
        return format;
    }

    private static int getNibble(byte[] block, int index) {
        int b = block[index / 2] & 0xFF;
        return (index % 2 == 0) ? (b >> 4) : (b & 0x0F);
    }

    private static void setNibble(byte[] block, int index, int value) {
        int byteIndex = index / 2;
        if (index % 2 == 0) {
            block[byteIndex] = (byte) ((block[byteIndex] & 0x0F) | ((value & 0x0F) << 4));
        } else {
            block[byteIndex] = (byte) ((block[byteIndex] & 0xF0) | (value & 0x0F));
        }
    }

    private static int[] extractAndValidatePin(byte[] clearBlock, String format, int maxPinLength, byte[] panBlock) {
        byte[] unmasked = clearBlock.clone();
        int expectedFormatNibble;
        boolean requirePadF;
        if (FORMAT_ISO_0.equals(format)) {
            for (int i = 0; i < 8; i++) {
                unmasked[i] = (byte) (clearBlock[i] ^ panBlock[i]);
            }
            expectedFormatNibble = 0;
            requirePadF = true;
        } else {
            expectedFormatNibble = 1;
            requirePadF = false;
        }

        if (getNibble(unmasked, 0) != expectedFormatNibble) {
            throw new CommandException("source PIN block format nibble mismatch");
        }
        int pinLen = getNibble(unmasked, 1);
        if (pinLen < 4 || pinLen > maxPinLength || pinLen > 12) {
            throw new CommandException("PIN length is out of allowed range");
        }
        int[] digits = new int[pinLen];
        for (int i = 0; i < pinLen; i++) {
            int digit = getNibble(unmasked, 2 + i);
            if (digit > 9) {
                throw new CommandException("source PIN block contains non-BCD PIN digit");
            }
            digits[i] = digit;
        }
        if (requirePadF) {
            for (int i = 2 + pinLen; i < 16; i++) {
                if (getNibble(unmasked, i) != 0x0F) {
                    throw new CommandException("source ISO-0 PIN block has invalid padding");
                }
            }
        }
        return digits;
    }

    private static byte[] buildPinBlock(int[] digits, String format, byte[] panBlock, CommandDeps deps) {
        byte[] block = new byte[8];
        if (FORMAT_ISO_0.equals(format)) {
            setNibble(block, 0, 0);
            setNibble(block, 1, digits.length);
            for (int i = 0; i < digits.length; i++) {
                setNibble(block, 2 + i, digits[i]);
            }
            for (int i = 2 + digits.length; i < 16; i++) {
                setNibble(block, i, 0x0F);
            }
            for (int i = 0; i < 8; i++) {
                block[i] = (byte) (block[i] ^ panBlock[i]);
            }
        } else {
            byte[] random = deps.random().bytes(8);
            setNibble(block, 0, 1);
            setNibble(block, 1, digits.length);
            for (int i = 0; i < digits.length; i++) {
                setNibble(block, 2 + i, digits[i]);
            }
            for (int i = 2 + digits.length; i < 16; i++) {
                setNibble(block, i, getNibble(random, i));
            }
        }
        return block;
    }

    private static byte[] translateIsoPin(RequestFrame request, CommandDeps deps, String sourceLmkType, String cmdName) {
        FieldReader reader = new FieldReader(request.body());
        TypedKey sourceTyped = readTypedKeyCipher(reader, "source key cipher");
        TypedKey targetTyped = readTypedKeyCipher(reader, "destination ZPK cipher");
        int maxPinLength = parseMaxPinLength(reader.text(2, "maximum PIN length"));
        byte[] blockCipher = reader.hexBytes(16, "source PIN block");
        String sourceFormat = requirePinFormat(reader.text(2, "source PIN block format"), "source PIN block format");
        String targetFormat = requirePinFormat(reader.text(2, "destination PIN block format"), "destination PIN block format");
        byte[] panBlock = parseDecimalPanBlock(reader.text(12, "account number"));
        requireNoTrailing(reader, cmdName);

        byte[] sourceLmk = deps.keys().keyByType(sourceLmkType);
        byte[] zpkLmk = deps.keys().keyByType(KEY_ZPK);
        byte[] sourceKey = RequestTrace.tripleDesDecrypt(sourceLmk, sourceTyped.cipher());
        byte[] targetKey = RequestTrace.tripleDesDecrypt(zpkLmk, targetTyped.cipher());

        byte[] clearBlock = RequestTrace.desCrypt(sourceKey, blockCipher, false);
        int[] digits = extractAndValidatePin(clearBlock, sourceFormat, maxPinLength, panBlock);
        byte[] outClearBlock = buildPinBlock(digits, targetFormat, panBlock, deps);
        byte[] newBlock = RequestTrace.desCrypt(targetKey, outClearBlock, true);
        RequestTrace.debugf("racal.pin",
                "racal pin command={} source_lmk={} target_lmk={} source_format={} target_format={} pin_length={} source_key_hex={} target_key_hex={}",
                cmdName, sourceLmkType, KEY_ZPK, sourceFormat, targetFormat, digits.length,
                Hex.encode(sourceKey), Hex.encode(targetKey));

        byte[] pinLenAscii = String.format("%02d", digits.length).getBytes(StandardCharsets.US_ASCII);
        byte[] targetFormatBytes = targetFormat.getBytes(StandardCharsets.US_ASCII);
        return CommandSupport.join(pinLenAscii, hex(newBlock), targetFormatBytes);
    }

    /** CA：DES/3DES PIN Block 从源 TPK（002）转加密到目标 ZPK（001）。 */
    public static final class TranslateTpkToZpkPin implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public TranslateTpkToZpkPin(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            return translateIsoPin(request, deps, KEY_TMK, "CA");
        }
    }

    /** CC：DES/3DES PIN Block 从源 ZPK（001）转到目标 ZPK（001）。 */
    public static final class TranslateDesPin implements lds.racal.protocol.Command {
        private final CommandDeps deps;

        public TranslateDesPin(CommandDeps deps) {
            this.deps = deps;
        }

        @Override
        public byte[] handle(RequestFrame request) {
            return translateIsoPin(request, deps, KEY_ZPK, "CC");
        }
    }
}
