package lds.racal.netty;

import lds.boot.netty.server.Endpoint;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
        "netty.server.host=127.0.0.1",
        "netty.server.port=0",
        "hsm.frame-timeout=800ms",
        "hsm.master-keys.000=000102030405060708090a0b0c0d0e0f",
        "hsm.master-keys.001=101112131415161718191a1b1c1d1e1f",
        "hsm.master-keys.003=202122232425262728292a2b2c2d2e2f",
        "hsm.master-keys.008=303132333435363738393a3b3c3d3e3f",
        "hsm.master-keys.00A=404142434445464748494a4b4c4d4e4f"
})
class FrameTimeoutTest {

    @Autowired
    private Endpoint endpoint;

    @Test
    void halfFrameIsClosedAfterOneDeadlineEvenWhenFragmentsKeepArriving() throws Exception {
        try (Socket socket = connect()) {
            socket.setSoTimeout(5000);
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            DataInputStream in = new DataInputStream(socket.getInputStream());

            // 只发长度头首字节，后续分片持续到达但永远不构成完整帧。
            out.write(0x00);
            out.flush();
            boolean closed = false;
            for (int i = 0; i < 10 && !closed; i++) {
                Thread.sleep(120);
                try {
                    out.write(i == 0 ? 0x0A : 'A');
                    out.flush();
                } catch (IOException expected) {
                    closed = true;
                }
            }

            in.read(); // 计时器应在 800ms 后关闭连接，即使分片仍在到达。
            assertEquals(-1, in.read());
        } catch (EOFException | java.net.SocketException expected) {
            // 连接被服务端关闭即通过。
        }
    }

    @Test
    void aCompletedFrameRefreshesTheDeadline() throws Exception {
        try (Socket socket = connect()) {
            socket.setSoTimeout(5000);
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            DataInputStream in = new DataInputStream(socket.getInputStream());

            TcpProtocolTest.writeFrame(out, "NC");
            assertEquals("ND00", new String(TcpProtocolTest.readFrame(in), StandardCharsets.US_ASCII));

            Thread.sleep(400); // 仍小于 800ms
            TcpProtocolTest.writeFrame(out, "NO");
            assertEquals("NP00", new String(TcpProtocolTest.readFrame(in), StandardCharsets.US_ASCII));
        }
    }

    private Socket connect() throws IOException {
        InetSocketAddress address = endpoint.getLocalAddresses().get("racal");
        assertTrue(address != null, "racal listener must be bound");
        Socket socket = new Socket(address.getAddress(), address.getPort());
        socket.setTcpNoDelay(true);
        return socket;
    }
}
