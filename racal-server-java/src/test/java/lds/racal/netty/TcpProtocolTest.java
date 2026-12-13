package lds.racal.netty;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import lds.boot.netty.server.Endpoint;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
        "netty.server.host=127.0.0.1",
        "netty.server.port=0",
        "hsm.frame-timeout=5s",
        "hsm.max-connections=2",
        "hsm.master-keys.000=000102030405060708090a0b0c0d0e0f",
        "hsm.master-keys.001=101112131415161718191a1b1c1d1e1f",
        "hsm.master-keys.003=202122232425262728292a2b2c2d2e2f",
        "hsm.master-keys.008=303132333435363738393a3b3c3d3e3f",
        "hsm.master-keys.00A=404142434445464748494a4b4c4d4e4f"
})
class TcpProtocolTest {

    @Autowired
    private Endpoint endpoint;

    @Test
    void rejectsOverflowAndReclaimsConnectionSlots() throws Exception {
        try (Socket first = connect(); Socket second = connect()) {
            writeFrame(new DataOutputStream(first.getOutputStream()), "NC");
            assertEquals("ND00", new String(readFrame(new DataInputStream(first.getInputStream())),
                    StandardCharsets.US_ASCII));
            writeFrame(new DataOutputStream(second.getOutputStream()), "NC");
            assertEquals("ND00", new String(readFrame(new DataInputStream(second.getInputStream())),
                    StandardCharsets.US_ASCII));
            try (Socket overflow = connect()) {
                assertEquals(-1, overflow.getInputStream().read());
            }
            first.shutdownOutput();
            second.shutdownOutput();
            assertEquals(-1, first.getInputStream().read());
            assertEquals(-1, second.getInputStream().read());
        }

        // The half-close path waits for pending replies and relinquishes admission.
        try (Socket replacement = connect()) {
            writeFrame(new DataOutputStream(replacement.getOutputStream()), "NO");
            replacement.shutdownOutput();
            var in = new DataInputStream(replacement.getInputStream());
            assertEquals("NP00", new String(readFrame(in), StandardCharsets.US_ASCII));
            assertEquals(-1, in.read());
        }
    }

    @Test
    void handshakeErrorsAndContinueOnSameConnection() throws Exception {
        try (Socket socket = connect()) {
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            DataInputStream in = new DataInputStream(socket.getInputStream());

            writeFrame(out, "NC");
            assertEquals("ND00", new String(readFrame(in), StandardCharsets.US_ASCII));

            writeFrame(out, "ZZ");
            assertEquals("Z[15", new String(readFrame(in), StandardCharsets.US_ASCII));

            writeFrame(out, "A0");
            assertEquals("A115", new String(readFrame(in), StandardCharsets.US_ASCII));

            writeFrame(out, "NO");
            assertEquals("NP00", new String(readFrame(in), StandardCharsets.US_ASCII));
        }
    }

    @Test
    void splitsAndCoalescesFrames() throws Exception {
        try (Socket socket = connect()) {
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            DataInputStream in = new DataInputStream(socket.getInputStream());

            ByteArrayOutputStream sticky = new ByteArrayOutputStream();
            sticky.writeBytes(frame("NC"));
            sticky.writeBytes(frame("NO"));
            out.write(sticky.toByteArray());
            out.flush();
            assertEquals("ND00", new String(readFrame(in), StandardCharsets.US_ASCII));
            assertEquals("NP00", new String(readFrame(in), StandardCharsets.US_ASCII));

            byte[] single = frame("NC");
            for (byte value : single) {
                out.write(value);
                out.flush();
                Thread.sleep(10);
            }
            assertEquals("ND00", new String(readFrame(in), StandardCharsets.US_ASCII));
        }
    }

    @Test
    void zeroLengthClosesConnection() throws Exception {
        assertCloses(out -> out.writeShort(0));
    }

    @Test
    void missingCommandClosesConnection() throws Exception {
        assertCloses(out -> out.write(frame("N")));
    }

    @Test
    void invalidFrameLengthClosesConnection() throws Exception {
        assertCloses(out -> {
            out.write(0x80);
            out.write(0x00);
        });
        assertCloses(out -> {
            out.write(0xFF);
            out.write(0xFF);
        });
    }

    private void assertCloses(Writer writer) throws Exception {
        try (Socket socket = connect()) {
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            writer.write(out);
            out.flush();
            DataInputStream in = new DataInputStream(socket.getInputStream());
            try {
                int value = in.read();
                assertEquals(-1, value, "connection should be closed without a response");
            } catch (EOFException | java.net.SocketException expected) {
                // 对端关闭是预期结果。
            }
        }
    }

    private Socket connect() throws IOException {
        InetSocketAddress address = endpoint.getLocalAddresses().get("racal");
        assertTrue(address != null, "racal listener must be bound");
        Socket socket = new Socket(address.getAddress(), address.getPort());
        socket.setSoTimeout(3000);
        socket.setTcpNoDelay(true);
        return socket;
    }

    static byte[] frame(String payload) {
        return frame(payload.getBytes(StandardCharsets.US_ASCII));
    }

    static byte[] frame(byte[] payload) {
        byte[] frame = new byte[2 + payload.length];
        frame[0] = (byte) (payload.length >>> 8);
        frame[1] = (byte) payload.length;
        System.arraycopy(payload, 0, frame, 2, payload.length);
        return frame;
    }

    static void writeFrame(DataOutputStream out, String payload) throws IOException {
        out.write(frame(payload));
        out.flush();
    }

    static byte[] readFrame(DataInputStream in) throws IOException {
        int length = in.readUnsignedShort();
        byte[] payload = new byte[length];
        in.readFully(payload);
        return payload;
    }

    @FunctionalInterface
    interface Writer {
        void write(DataOutputStream out) throws IOException;
    }
}
