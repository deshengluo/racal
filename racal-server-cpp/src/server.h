#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "bytes.h"
#include "commands/commands.h"
#include "config.h"
#include "dispatcher.h"
#include "keys.h"
#include "random_source.h"

namespace racal {

// 单线程 poll 事件循环：
// 每轮读写共用一个绝对期限，支持拆包、粘包、半关闭、连接上限和写队列高水位。
class Server {
public:
    Server(const Config& config, std::shared_ptr<MasterKeyProvider> keys,
           std::shared_ptr<KeySource> random);
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    // 绑定并开始监听。端口为 0 时由系统分配，可通过 port() 读取实际端口。
    void bindAndListen();

    uint16_t port() const noexcept { return port_; }
    std::string boundAddress() const;

    // 阻塞运行，直到 requestStop() 或进程收到 SIGINT/SIGTERM。
    void run();

    void requestStop();

private:
    struct PendingOutput {
        Bytes data;
        std::size_t offset = 0;
        std::chrono::steady_clock::time_point deadline;
    };

    struct Connection {
        int fd = -1;
        std::string id;
        Bytes input;
        std::deque<PendingOutput> output;
        std::size_t output_bytes = 0;
        std::chrono::steady_clock::time_point read_deadline;
        bool input_closed = false;
        bool reading_enabled = true;
    };

    void acceptConnections();
    bool readConnection(Connection& connection);
    bool processInput(Connection& connection);
    bool writeConnection(Connection& connection);
    void closeConnection(Connection& connection);
    void closeAllConnections();
    void timeoutConnection(Connection& connection);
    void expireDeadlines();
    std::chrono::steady_clock::time_point earliestDeadline(const Connection& connection) const;
    std::chrono::steady_clock::duration nextPollDelay() const;
    bool handleWakeAndStop();

    Config config_;
    std::unique_ptr<CommandDispatcher> dispatcher_;

    int listener_ = -1;
    uint16_t port_ = 0;
    std::string bound_host_;
    std::string bound_address_;
    int wake_read_ = -1;
    int wake_write_ = -1;
    std::atomic<bool> stop_requested_{false};
    uint64_t next_connection_id_ = 1;
    std::unordered_map<int, std::unique_ptr<Connection>> connections_;
};

// 安装 SIGINT/SIGTERM 停止标志并忽略 SIGPIPE。
void installSignalHandlers();

}  // namespace racal
