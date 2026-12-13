package lds.racal.command;

import lds.racal.config.KeySource;
import lds.racal.config.MasterKeyProvider;
import lds.racal.protocol.Command;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 用命令码查表分发，17 个命令码中 NC / NO 共用同一个实现。
 */
public final class CommandRegistry {

    private CommandRegistry() {
    }

    public static Map<String, Command> create(MasterKeyProvider keys, KeySource random) {
        CommandDeps deps = new CommandDeps(keys, random);
        Map<String, Command> commands = new LinkedHashMap<>();

        Command handshake = new HandshakeCommand();
        commands.put("NC", handshake);
        commands.put("NO", handshake);

        commands.put("A0", new KeygenDesCommands.GenerateDesKey(deps));
        commands.put("A6", new KeygenDesCommands.ImportKeyUnderZmk(deps));
        commands.put("A8", new KeygenDesCommands.ExportKeyUnderZmk(deps));
        commands.put("IA", new KeygenDesCommands.GenerateZpk(deps));
        commands.put("FI", new KeygenDesCommands.GenerateZekZak(deps));
        commands.put("HC", new KeygenDesCommands.GenerateTmkTpkPvk(deps));
        commands.put("HA", new KeygenDesCommands.GenerateTak(deps));

        commands.put("CA", new PinCommands.TranslateTpkToZpkPin(deps));
        commands.put("CC", new PinCommands.TranslateDesPin(deps));

        commands.put("MS", new MacCommands.GenerateDesMac(deps));
        commands.put("M6", new MacCommands.GenerateMac(deps));
        commands.put("M8", new MacCommands.VerifyMac(deps));

        commands.put("E0", new DataCommands.CryptDataDes(deps));
        commands.put("M0", new DataCommands.EncryptDataBlock(deps));
        commands.put("M2", new DataCommands.DecryptDataBlock(deps));

        return Map.copyOf(commands);
    }
}
