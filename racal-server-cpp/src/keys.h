#pragma once

#include <array>
#include <cstddef>
#include <map>
#include <string>
#include <string_view>

#include "bytes.h"

namespace racal {

constexpr std::size_t MASTER_KEY_LEN = 16;

constexpr std::array<std::string_view, 6> MASTER_KEY_TYPES = {"000", "001", "002", "003",
                                                              "008", "00A"};

// 按请求把报文中的 3 字符类型码映射到 16 字节主密钥。
class MasterKeyProvider {
public:
    virtual ~MasterKeyProvider() = default;

    // 类型码不受支持时抛 CommandError。
    virtual Bytes keyByType(const std::string& type) const = 0;
};

// 启动时校验六个主密钥，请求处理期间按类型查表。
class ConfiguredMasterKeyProvider : public MasterKeyProvider {
public:
    explicit ConfiguredMasterKeyProvider(std::map<std::string, std::string> configured);

    Bytes keyByType(const std::string& type) const override;

private:
    std::map<std::string, Bytes> keys_;
};

}  // namespace racal
