#include "commands/commands.h"

#include "commands/internal.h"

namespace racal {

std::map<std::string, Command> createCommands(const CommandDeps& deps) {
    std::map<std::string, Command> commands;

    commands.emplace("NC", [](const RequestFrame& request) {
        return commands::handleHandshake(request);
    });
    commands.emplace("NO", [](const RequestFrame& request) {
        return commands::handleHandshake(request);
    });

    commands.emplace("A0", [deps](const RequestFrame& request) {
        return commands::generateDesKey(request, deps);
    });
    commands.emplace("A6", [deps](const RequestFrame& request) {
        return commands::importKeyUnderZmk(request, deps);
    });
    commands.emplace("A8", [deps](const RequestFrame& request) {
        return commands::exportKeyUnderZmk(request, deps);
    });
    commands.emplace("IA", [deps](const RequestFrame& request) {
        return commands::generateZpk(request, deps);
    });
    commands.emplace("FI", [deps](const RequestFrame& request) {
        return commands::generateZekZak(request, deps);
    });
    commands.emplace("HC", [deps](const RequestFrame& request) {
        return commands::generateTmkTpkPvk(request, deps);
    });
    commands.emplace("HA", [deps](const RequestFrame& request) {
        return commands::generateTak(request, deps);
    });

    commands.emplace("CA", [deps](const RequestFrame& request) {
        return commands::translateTpkToZpkPin(request, deps);
    });
    commands.emplace("CC", [deps](const RequestFrame& request) {
        return commands::translateDesPin(request, deps);
    });

    commands.emplace("MS", [deps](const RequestFrame& request) {
        return commands::generateDesMac(request, deps);
    });
    commands.emplace("M6", [deps](const RequestFrame& request) {
        return commands::generateMac(request, deps);
    });
    commands.emplace("M8", [deps](const RequestFrame& request) {
        return commands::verifyMac(request, deps);
    });

    commands.emplace("E0", [deps](const RequestFrame& request) {
        return commands::cryptDataDes(request, deps);
    });
    commands.emplace("M0", [deps](const RequestFrame& request) {
        return commands::encryptDataBlock(request, deps);
    });
    commands.emplace("M2", [deps](const RequestFrame& request) {
        return commands::decryptDataBlock(request, deps);
    });

    return commands;
}

}  // namespace racal
