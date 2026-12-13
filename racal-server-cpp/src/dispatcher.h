#pragma once

#include <cstddef>
#include <map>
#include <string>

#include "bytes.h"
#include "commands/commands.h"

namespace racal {

// 请求 payload 到响应 payload 的唯一入口。
// 无法拆解请求或响应超长时抛 ParseError，由传输层关闭连接；
// 未知指令、字段错误和算法错误统一返回状态码 15 并保持连接。
class CommandDispatcher {
public:
    CommandDispatcher(std::size_t head_length, std::map<std::string, Command> commands);

    std::size_t headLength() const noexcept { return head_length_; }

    Bytes dispatch(const Bytes& payload, const std::string& connection_id) const;

private:
    std::string safeCode(const Bytes& payload) const;

    std::size_t head_length_;
    std::map<std::string, Command> commands_;
};

}  // namespace racal
