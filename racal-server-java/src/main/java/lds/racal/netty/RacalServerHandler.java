package lds.racal.netty;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.socket.ChannelInputShutdownEvent;
import io.netty.util.concurrent.ScheduledFuture;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

final class RacalServerHandler extends SimpleChannelInboundHandler<ByteBuf> {

    private final RacalServerProcessor processor;
    private final Semaphore connections;
    private final long timeoutNanos;
    private final Deque<Long> writeDeadlines = new ArrayDeque<>();

    private ScheduledFuture<?> deadlineCheck;
    private long readDeadline;
    private boolean admitted;
    private boolean inputClosed;

    RacalServerHandler(RacalServerProcessor processor, Semaphore connections, long timeoutNanos) {
        this.processor = processor;
        this.connections = connections;
        this.timeoutNanos = timeoutNanos;
    }

    @Override
    public void channelActive(ChannelHandlerContext ctx) {
        admitted = connections.tryAcquire();
        if (!admitted) {
            ctx.close();
            return;
        }
        readDeadline = System.nanoTime() + timeoutNanos;
        checkDeadline(ctx);
        ctx.fireChannelActive();
    }

    @Override
    protected void channelRead0(ChannelHandlerContext ctx, ByteBuf request) {
        if (!ctx.channel().isActive()) {
            return;
        }
        if (!ctx.channel().isWritable()) {
            ctx.close();
            return;
        }
        if (remainingNanos() <= 0) {
            ctx.close();
            return;
        }

        byte[] response = processor.process(ctx, request);
        if (response == null) {
            ctx.close();
            return;
        }
        if (remainingNanos() <= 0) {
            ctx.close();
            return;
        }

        ByteBuf frame = ctx.alloc().ioBuffer(Short.BYTES + response.length);
        frame.writeShort(response.length).writeBytes(response);
        writeDeadlines.addLast(readDeadline);
        readDeadline = System.nanoTime() + timeoutNanos;
        ctx.writeAndFlush(frame).addListener(result -> {
            long completedDeadline = writeDeadlines.removeFirst();
            if (!result.isSuccess()) {
                ctx.close();
            } else if (completedDeadline - System.nanoTime() <= 0 && ctx.channel().isActive()) {
                ctx.close();
            } else if (inputClosed && writeDeadlines.isEmpty()) {
                ctx.close();
            }
        });
    }

    @Override
    public void channelWritabilityChanged(ChannelHandlerContext ctx) {
        // The decoder may still deliver frames buffered in the current read.
        // channelRead0 closes on a second enqueue above the high watermark.
        ctx.channel().config().setAutoRead(ctx.channel().isWritable() && !inputClosed);
        ctx.fireChannelWritabilityChanged();
    }

    @Override
    public void userEventTriggered(ChannelHandlerContext ctx, Object event) {
        if (event instanceof ChannelInputShutdownEvent) {
            inputClosed = true;
            ctx.channel().config().setAutoRead(false);
            if (writeDeadlines.isEmpty()) {
                ctx.close();
            }
        }
        ctx.fireUserEventTriggered(event);
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) {
        if (deadlineCheck != null) {
            deadlineCheck.cancel(false);
        }
        if (admitted) {
            admitted = false;
            connections.release();
        }
        ctx.fireChannelInactive();
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        ctx.close();
    }

    private long remainingNanos() {
        Long oldestWrite = writeDeadlines.peekFirst();
        long deadline = oldestWrite == null ? readDeadline : oldestWrite;
        return deadline - System.nanoTime();
    }

    private void checkDeadline(ChannelHandlerContext ctx) {
        if (!ctx.channel().isActive()) {
            return;
        }
        long remaining = remainingNanos();
        if (remaining <= 0) {
            ctx.close();
        } else {
            deadlineCheck = ctx.executor().schedule(() -> checkDeadline(ctx), remaining, TimeUnit.NANOSECONDS);
        }
    }
}
