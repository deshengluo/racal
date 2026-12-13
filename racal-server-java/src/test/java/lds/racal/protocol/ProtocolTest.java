package lds.racal.protocol;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import lds.racal.trace.RequestTrace;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProtocolTest {

    @Test
    void frameRoundTrip() throws Exception {
        byte[] frame = FrameCodec.encode("ND00".getBytes(StandardCharsets.US_ASCII));
        assertArrayEquals(new byte[]{0, 4, 'N', 'D', '0', '0'}, frame);
        assertEquals(4, FrameCodec.decodeLength(new byte[]{frame[0], frame[1]}));
    }

    @Test
    void frameRejectsInvalidLengths() {
        assertThrows(ParseException.class, () -> FrameCodec.decodeLength(new byte[]{(byte) 0xFF, (byte) 0xFF}));
        assertThrows(ParseException.class, () -> FrameCodec.decodeLength(new byte[]{0}));
        assertThrows(ParseException.class, () -> FrameCodec.encode(new byte[32768]));
    }

    @Test
    void parsesRequestAndBuildsResponseCode() throws Exception {
        RequestFrame request = RequestFrame.parse("NC".getBytes(StandardCharsets.US_ASCII), 0);
        assertEquals("NC", request.codeText());
        assertEquals("ND", new String(request.responseCode(), StandardCharsets.US_ASCII));
        assertEquals(0, request.body().length);

        RequestFrame withHead = RequestFrame.parse("HEADA0hello".getBytes(StandardCharsets.US_ASCII), 4);
        assertEquals("HEAD", new String(withHead.head(), StandardCharsets.US_ASCII));
        assertEquals("A0", withHead.codeText());
        assertEquals("hello", new String(withHead.body(), StandardCharsets.US_ASCII));

        assertThrows(ParseException.class, () -> RequestFrame.parse("N".getBytes(StandardCharsets.US_ASCII), 0));
    }

    @Test
    void responseBuildsStatusAndHead() throws Exception {
        RequestFrame request = RequestFrame.parse("NC".getBytes(StandardCharsets.US_ASCII), 0);
        assertEquals("ND00", new String(ResponseBuilder.build(request, null, false), StandardCharsets.US_ASCII));
        assertEquals("ND15", new String(ResponseBuilder.build(request, "ignored".getBytes(StandardCharsets.US_ASCII), true),
                StandardCharsets.US_ASCII));
    }

    @Test
    void fieldReaderReadsSequentialFields() {
        byte[] body = "1001X0123456789abcdeffedcba9876543210008".getBytes(StandardCharsets.US_ASCII);
        FieldReader reader = new FieldReader(body);

        assertEquals('1', reader.mode("mode"));
        assertEquals("001", reader.text(3, "key type"));
        assertTrue(reader.optionalMarker((byte) 'X'));
        assertArrayEquals(TestHex.decode("0123456789abcdeffedcba9876543210"),
                reader.hexBytes(32, "working key"));
        assertEquals(8, reader.lengthHex(3, "length"));
        assertEquals(0, reader.remainingSize());
    }

    @Test
    void fieldReaderRejectsBadInput() {
        FieldReader reader = new FieldReader("0zz".getBytes(StandardCharsets.US_ASCII));
        assertEquals('0', reader.mode("mode"));
        assertThrows(CommandException.class, () -> reader.hexBytes(8, "key"));
        assertThrows(CommandException.class, () -> new FieldReader("2".getBytes(StandardCharsets.US_ASCII)).mode("mode"));
        assertThrows(CommandException.class,
                () -> new FieldReader("zzz".getBytes(StandardCharsets.US_ASCII)).lengthHex(3, "length"));
        assertThrows(CommandException.class,
                () -> new FieldReader("8000".getBytes(StandardCharsets.US_ASCII)).lengthHex(4, "length"));
        assertFalse(new FieldReader(new byte[0]).optionalMarker((byte) 'X'));
    }

    @Test
    void hexLengthFormattingPadsToMinimumWidth() {
        assertEquals("008", String.format("%03x", 8));
        assertEquals("1000", String.format("%03x", 4096));
    }

    @Test
    void requestTraceTextUsesUtf8() {
        assertEquals("NC00", RequestTrace.text("NC00".getBytes(StandardCharsets.UTF_8)));
        assertEquals("中文", RequestTrace.text("中文".getBytes(StandardCharsets.UTF_8)));
        assertEquals("\uFFFD" + "A", RequestTrace.text(new byte[]{(byte) 0xff, 'A'}));
    }

    @Test
    void formatDataFieldPrefersTextOverHex() {
        assertEquals("text=\"NC00\"", RequestTrace.formatDataField("NC00".getBytes(StandardCharsets.UTF_8)));
        assertEquals("text=\"中文\"", RequestTrace.formatDataField("中文".getBytes(StandardCharsets.UTF_8)));
        assertEquals("hex=ff41", RequestTrace.formatDataField(new byte[]{(byte) 0xff, 'A'}));
        assertEquals("hex=4e430a", RequestTrace.formatDataField("NC\n".getBytes(StandardCharsets.US_ASCII)));
        assertEquals("hex=4e43c280", RequestTrace.formatDataField(new byte[]{'N', 'C', (byte) 0xc2, (byte) 0x80}));
    }

    @Test
    void dispatcherDebugLogsSingleRequestAndResponseWithoutDuplicateHex() throws Exception {
        Logger logger = (Logger) LoggerFactory.getLogger("test.dispatcher.logging");
        Level previousLevel = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            CommandDispatcher dispatcher = new CommandDispatcher(
                    0,
                    Map.of("NC", req -> new byte[0], "BX", req -> new byte[]{(byte) 0x80, 0x01}),
                    logger);

            dispatcher.dispatch("NC".getBytes(StandardCharsets.US_ASCII), "c1");
            assertEquals(2, appender.list.size());
            String reqLog = appender.list.get(0).getFormattedMessage();
            String respLog = appender.list.get(1).getFormattedMessage();
            assertTrue(reqLog.contains("racal request connection=c1 code=NC length=2 text=\"NC\""));
            assertFalse(reqLog.contains("hex="));
            assertTrue(respLog.contains("racal response connection=c1 code=ND status=00 outcome=ok length=4 text=\"ND00\""));
            assertFalse(respLog.contains("hex="));

            appender.list.clear();
            dispatcher.dispatch("BX".getBytes(StandardCharsets.US_ASCII), "c1");
            assertEquals(2, appender.list.size());
            String binRespLog = appender.list.get(1).getFormattedMessage();
            assertTrue(binRespLog.contains("hex=425930308001"));
            assertFalse(binRespLog.contains("text="));
        } finally {
            logger.detachAppender(appender);
            logger.setLevel(previousLevel);
        }
    }

    @Test
    void cryptoTraceLogsAtTraceLevelOnly() {
        Logger cryptoLogger = (Logger) LoggerFactory.getLogger("racal.crypto");
        Level previousLevel = cryptoLogger.getLevel();
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        cryptoLogger.addAppender(appender);
        RequestTrace.begin();
        try {
            byte[] key = TestHex.decode("133457799bbcdff1");
            byte[] plain = TestHex.decode("0123456789abcdef");

            cryptoLogger.setLevel(Level.DEBUG);
            RequestTrace.desEncrypt(key, plain);
            assertEquals(0, appender.list.size());

            cryptoLogger.setLevel(Level.TRACE);
            RequestTrace.desEncrypt(key, plain);
            assertEquals(1, appender.list.size());
            assertEquals(Level.TRACE, appender.list.get(0).getLevel());
        } finally {
            RequestTrace.end();
            cryptoLogger.detachAppender(appender);
            cryptoLogger.setLevel(previousLevel);
        }
    }

    private static final class TestHex {
        static byte[] decode(String text) {
            return java.util.HexFormat.of().parseHex(text);
        }
    }
}
