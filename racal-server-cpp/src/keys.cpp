#include "keys.h"

#include "error.h"
#include "hex.h"

namespace racal {
namespace {

Bytes parseRequired(const std::map<std::string, std::string>& configured,
                    const std::string& type) {
    auto found = configured.find(type);
    if (found == configured.end()) {
        throw ConfigError("master_keys." + type + " must be exactly 32 hex characters");
    }
    if (found->second.size() != 32) {
        throw ConfigError("master_keys." + type + " must be exactly 32 hex characters");
    }
    Bytes decoded;
    try {
        decoded = decodeHex(found->second);
    } catch (const CommandError&) {
        throw ConfigError("master_keys." + type +
                          " must contain only hexadecimal characters");
    }
    if (decoded.size() != MASTER_KEY_LEN) {
        throw ConfigError("master_keys." + type + " must decode to 16 bytes");
    }
    return decoded;
}

}  // namespace

ConfiguredMasterKeyProvider::ConfiguredMasterKeyProvider(
    std::map<std::string, std::string> configured) {
    for (const std::string_view type : MASTER_KEY_TYPES) {
        const std::string code(type);
        keys_.emplace(code, parseRequired(configured, code));
    }
}

Bytes ConfiguredMasterKeyProvider::keyByType(const std::string& type) const {
    const auto found = keys_.find(type);
    if (found == keys_.end()) {
        throw CommandError("unsupported master key type");
    }
    return found->second;
}

}  // namespace racal
