package lds.racal.netty;

import io.netty.channel.WriteBufferWaterMark;
import io.netty.channel.socket.SocketChannel;
import lds.boot.netty.ByteBufMessageDecoder;
import lds.boot.netty.MessageLogHandler;
import lds.boot.netty.server.NettyChannelInitializer;

import java.util.concurrent.Semaphore;

public final class RacalChannelInitializer extends NettyChannelInitializer {

    private final RacalServerProcessor processor;
    private final Semaphore connections;
    private final MessageLogHandler messageLogHandler;
    private final long timeoutNanos;
    private final WriteBufferWaterMark waterMark;

    public RacalChannelInitializer(RacalServerProcessor processor,
                                 MessageLogHandler messageLogHandler,
                                 long timeoutNanos, int writeBufferHighBytes,
                                 int maxConnections) {
        super("racal");
        this.processor = processor;
        this.connections = new Semaphore(maxConnections);
        this.messageLogHandler = messageLogHandler;
        this.timeoutNanos = timeoutNanos;
        this.waterMark = new WriteBufferWaterMark(writeBufferHighBytes / 2, writeBufferHighBytes);
    }

    @Override
    protected void initChannel(SocketChannel channel) {
        channel.config().setAllowHalfClosure(true);
        channel.config().setWriteBufferWaterMark(waterMark);
        channel.pipeline().addLast(
                new ByteBufMessageDecoder(),
                messageLogHandler,
                new RacalServerHandler(processor, connections, timeoutNanos));
    }
}
