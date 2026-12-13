package lds.racal.netty;

import lds.boot.netty.server.Endpoint;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
        "netty.server.host=127.0.0.1",
        "netty.server.port=0",
        "hsm.head-length=4",
        "hsm.frame-timeout=5s",
        "hsm.master-keys.000=000102030405060708090a0b0c0d0e0f",
        "hsm.master-keys.001=101112131415161718191a1b1c1d1e1f",
        "hsm.master-keys.003=202122232425262728292a2b2c2d2e2f",
        "hsm.master-keys.008=303132333435363738393a3b3c3d3e3f",
        "hsm.master-keys.00A=404142434445464748494a4b4c4d4e4f"
})
class HeadLengthProtocolTest {

    @Autowired
    private Endpoint endpoint;

    @Test
    void echoesRawHeadBytes() throws Exception {
        InetSocketAddress address = endpoint.getLocalAddresses().get("racal");
        try (Socket socket = new Socket(address.getAddress(), address.getPort())) {
            socket.setSoTimeout(3000);
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            DataInputStream in = new DataInputStream(socket.getInputStream());

            byte[] payload = new byte[]{0x00, (byte) 0xFF, 'A', 'B', 'N', 'C'};
            out.write(TcpProtocolTest.frame(payload));
            out.flush();

            byte[] response = TcpProtocolTest.readFrame(in);
            assertArrayEquals(new byte[]{0x00, (byte) 0xFF, 'A', 'B', 'N', 'D', '0', '0'}, response);
        }
    }

    @Test
    void parsesCommandAfterAsciiHead() throws Exception {
        InetSocketAddress address = endpoint.getLocalAddresses().get("racal");
        try (Socket socket = new Socket(address.getAddress(), address.getPort())) {
            socket.setSoTimeout(3000);
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            DataInputStream in = new DataInputStream(socket.getInputStream());

            out.write(TcpProtocolTest.frame("HEADNC"));
            out.flush();
            assertEquals("HEADND00",
                    new String(TcpProtocolTest.readFrame(in), java.nio.charset.StandardCharsets.US_ASCII));
        }
    }
}
