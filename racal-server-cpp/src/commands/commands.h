#pragma once

#include <functional>
#include <map>
#include <memory>
#include <string>

#include "bytes.h"
#include "keys.h"
#include "protocol.h"
#include "random_source.h"

namespace racal {

// 指令所需的外部能力：主密钥查找与新密钥生成。
struct CommandDeps {
    std::shared_ptr<MasterKeyProvider> keys;
    std::shared_ptr<KeySource> random;
};

// 一条指令只读取请求体并返回业务结果；状态码由分发器统一补齐。
using Command = std::function<Bytes(const RequestFrame&)>;

// 用命令码查表分发，17 个命令码中 NC / NO 共用同一个实现。
std::map<std::string, Command> createCommands(const CommandDeps& deps);

}  // namespace racal
