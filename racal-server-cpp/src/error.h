#pragma once

#include <stdexcept>
#include <string>

namespace racal {

// 指令字段、算法或密钥错误。分发器会把它转换为响应状态 15，并保持连接。
class CommandError : public std::runtime_error {
public:
    explicit CommandError(const std::string& message) : std::runtime_error(message) {}
};

// 请求无法形成一次可应答交互时抛出。传输层收到后关闭连接，不写响应。
class ParseError : public std::runtime_error {
public:
    explicit ParseError(const std::string& category)
        : std::runtime_error(category), category_(category) {}

    const std::string& category() const noexcept { return category_; }

private:
    std::string category_;
};

// 启动配置错误。进程打印错误后以非零状态退出。
class ConfigError : public std::runtime_error {
public:
    explicit ConfigError(const std::string& message) : std::runtime_error(message) {}
};

}  // namespace racal
