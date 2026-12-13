package lds.racal.netty;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import lds.racal.protocol.CommandDispatcher;
import lds.racal.protocol.ParseException;

/** Converts the borrowed LDS request payload into the protocol layer's byte representation. */
public final class RacalServerProcessor {

    private final CommandDispatcher dispatcher;

    public RacalServerProcessor(CommandDispatcher dispatcher) {
        this.dispatcher = dispatcher;
    }

    byte[] process(ChannelHandlerContext ctx, ByteBuf request) {
        byte[] payload = new byte[request.readableBytes()];
        request.readBytes(payload);
        try {
            return dispatcher.dispatch(payload, ctx.channel().id().asShortText());
        } catch (ParseException ex) {
            return null;
        }
    }
}
