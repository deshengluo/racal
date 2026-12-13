#pragma once

#include <map>
#include <memory>
#include <string>

#include "bytes.h"
#include "commands/commands.h"
#include "dispatcher.h"
#include "hex.h"
#include "keys.h"
#include "random_source.h"

namespace test {

inline std::map<std::string, std::string> syntheticKeys() {
    return {
        {"000", "000102030405060708090a0b0c0d0e0f"},
        {"001", "101112131415161718191a1b1c1d1e1f"},
        {"002", "505152535455565758595a5b5c5d5e5f"},
        {"003", "202122232425262728292a2b2c2d2e2f"},
        {"008", "303132333435363738393a3b3c3d3e3f"},
        {"00A", "404142434445464748494a4b4c4d4e4f"},
    };
}

inline std::unique_ptr<racal::CommandDispatcher> makeDispatcher(std::size_t head_length = 0) {
    auto keys = std::make_shared<racal::ConfiguredMasterKeyProvider>(syntheticKeys());
    auto random = std::make_shared<racal::DeterministicKeySource>();
    return std::make_unique<racal::CommandDispatcher>(
        head_length, racal::createCommands(racal::CommandDeps{std::move(keys), std::move(random)}));
}

inline racal::Bytes hexToBytes(const std::string& text) {
    return racal::decodeHex(text);
}

inline std::string bytesToHex(const racal::Bytes& data) {
    return racal::encodeHex(data);
}

inline racal::Bytes processBytes(std::size_t head_length, const racal::Bytes& payload) {
    return makeDispatcher(head_length)->dispatch(payload, "test");
}

inline std::string processText(std::size_t head_length, const std::string& payload) {
    const racal::Bytes response =
        processBytes(head_length, racal::Bytes(payload.begin(), payload.end()));
    return std::string(response.begin(), response.end());
}

}  // namespace test
