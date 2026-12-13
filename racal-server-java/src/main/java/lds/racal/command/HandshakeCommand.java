package lds.racal.command;

import lds.racal.protocol.Command;

/**
 * NC / NO：握手与心跳，直接成功且没有结果体。
 */
public final class HandshakeCommand implements Command {

    @Override
    public byte[] handle(lds.racal.protocol.RequestFrame request) {
        return new byte[0];
    }
}
