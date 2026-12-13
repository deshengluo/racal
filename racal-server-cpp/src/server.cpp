#include "server.h"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <vector>

#if defined(_WIN32)
#error "racal-server-cpp 当前仅支持 POSIX 平台"
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "error.h"
#include "logging.h"
#include "protocol.h"
#include "snowflake.h"

namespace racal {
namespace {

volatile std::sig_atomic_t g_signal_stop = 0;

void handleStopSignal(int) {
    g_signal_stop = 1;
}

void setNonBlocking(int fd) {
#if defined(_WIN32)
    u_long value = 1;
    ioctlsocket(fd, FIONBIO, &value);
#else
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    const int descriptor_flags = ::fcntl(fd, F_GETFD, 0);
    if (descriptor_flags >= 0) {
        ::fcntl(fd, F_SETFD, descriptor_flags | FD_CLOEXEC);
    }
#endif
}

std::string formatAddress(const std::string& host, uint16_t port) {
    if (host.find(':') != std::string::npos) {
        return "[" + host + "]:" + std::to_string(port);
    }
    return host + ":" + std::to_string(port);
}

std::chrono::steady_clock::time_point addTimeout(
    std::chrono::steady_clock::time_point now, std::chrono::nanoseconds timeout) {
    // 防止 RACAL_FRAME_TIMEOUT 取极大值时 time_point 加法有符号溢出。
    const auto maximum = std::chrono::steady_clock::time_point::max();
    if (timeout > maximum - now) {
        return maximum;
    }
    return now + timeout;
}

}  // namespace

void installSignalHandlers() {
    std::signal(SIGINT, handleStopSignal);
    std::signal(SIGTERM, handleStopSignal);
    std::signal(SIGPIPE, SIG_IGN);
}

Server::Server(const Config& config, std::shared_ptr<MasterKeyProvider> keys,
               std::shared_ptr<KeySource> random)
    : config_(config),
      dispatcher_(std::make_unique<CommandDispatcher>(
          config.head_length, createCommands(CommandDeps{std::move(keys), std::move(random)}))) {
    int pipe_fds[2] = {-1, -1};
    if (::pipe(pipe_fds) == 0) {
        wake_read_ = pipe_fds[0];
        wake_write_ = pipe_fds[1];
        setNonBlocking(wake_read_);
        setNonBlocking(wake_write_);
    }
}

Server::~Server() {
    closeAllConnections();
    if (listener_ >= 0) {
        ::close(listener_);
        listener_ = -1;
    }
    if (wake_read_ >= 0) {
        ::close(wake_read_);
        wake_read_ = -1;
    }
    if (wake_write_ >= 0) {
        ::close(wake_write_);
        wake_write_ = -1;
    }
}

void Server::bindAndListen() {
    if (listener_ >= 0) {
        return;
    }

    const uint16_t listen_port = config_.listenerPort();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    const std::string service = std::to_string(listen_port);
    addrinfo* results = nullptr;
    const int resolved = ::getaddrinfo(config_.host.c_str(), service.c_str(), &hints, &results);
    if (resolved != 0) {
        throw ConfigError("无法解析监听地址 " + config_.host + ": " + ::gai_strerror(resolved));
    }

    int last_error = 0;
    for (addrinfo* candidate = results; candidate != nullptr; candidate = candidate->ai_next) {
        const int fd = ::socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
        if (fd < 0) {
            last_error = errno;
            continue;
        }
        const int enabled = config_.reuse_address ? 1 : 0;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled));
        if (::bind(fd, candidate->ai_addr, candidate->ai_addrlen) != 0) {
            last_error = errno;
            ::close(fd);
            continue;
        }
        if (::listen(fd, static_cast<int>(config_.backlog)) != 0) {
            last_error = errno;
            ::close(fd);
            continue;
        }
        setNonBlocking(fd);
        listener_ = fd;
        break;
    }
    ::freeaddrinfo(results);

    if (listener_ < 0) {
        throw ConfigError("无法绑定监听地址 " + config_.host + ":" + std::to_string(listen_port) +
                          ": " + std::strerror(last_error));
    }

    sockaddr_storage address{};
    socklen_t address_length = sizeof(address);
    if (::getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &address_length) == 0) {
        char host[NI_MAXHOST] = {0};
        char port[NI_MAXSERV] = {0};
        if (::getnameinfo(reinterpret_cast<sockaddr*>(&address), address_length, host,
                          sizeof(host), port, sizeof(port),
                          NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
            bound_host_ = host;
            port_ = static_cast<uint16_t>(std::stoi(port));
            bound_address_ = formatAddress(bound_host_, port_);
        }
    }
    if (bound_address_.empty()) {
        bound_host_ = config_.host;
        port_ = listen_port;
        bound_address_ = formatAddress(bound_host_, port_);
    }
}

std::string Server::boundAddress() const {
    return bound_address_;
}

void Server::requestStop() {
    stop_requested_.store(true, std::memory_order_relaxed);
    if (wake_write_ >= 0) {
        const uint8_t byte = 1;
        const ssize_t ignored = ::write(wake_write_, &byte, 1);
        (void)ignored;
    }
}

bool Server::handleWakeAndStop() {
    if (wake_read_ >= 0) {
        uint8_t buffer[64];
        while (true) {
            const ssize_t read_size = ::read(wake_read_, buffer, sizeof(buffer));
            if (read_size > 0) {
                continue;
            }
            if (read_size < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
    }
    return stop_requested_.load(std::memory_order_relaxed);
}

void Server::acceptConnections() {
    while (true) {
        sockaddr_storage address{};
        socklen_t address_length = sizeof(address);
        const int fd =
            ::accept(listener_, reinterpret_cast<sockaddr*>(&address), &address_length);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == ECONNABORTED) {
                continue;
            }
            break;
        }

        setNonBlocking(fd);
        const int enabled = config_.tcp_no_delay ? 1 : 0;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled));

        if (connections_.size() >= config_.max_connections) {
            ::close(fd);
            continue;
        }

        auto connection = std::make_unique<Connection>();
        connection->fd = fd;
        connection->id = "conn-" + std::to_string(next_connection_id_++);
        connection->read_deadline = addTimeout(std::chrono::steady_clock::now(), config_.frame_timeout);
        connections_.emplace(fd, std::move(connection));
    }
}

bool Server::readConnection(Connection& connection) {
    uint8_t buffer[65536];
    while (true) {
        const ssize_t read_size = ::recv(connection.fd, buffer, sizeof(buffer), 0);
        if (read_size > 0) {
            connection.input.insert(connection.input.end(), buffer, buffer + read_size);
            if (!processInput(connection)) {
                return false;
            }
            // 写队列达到高水位时暂停读取。
            if (!connection.reading_enabled) {
                return true;
            }
            continue;
        }
        if (read_size == 0) {
            connection.input_closed = true;
            connection.reading_enabled = false;
            return processInput(connection);
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return processInput(connection);
        }
        closeConnection(connection);
        return false;
    }
}

bool Server::processInput(Connection& connection) {
    while (connection.input.size() >= 2) {
        const std::size_t length =
            (static_cast<std::size_t>(connection.input[0]) << 8) | connection.input[1];
        if (length == 0 || length > MAX_PAYLOAD_LENGTH) {
            closeConnection(connection);
            return false;
        }
        if (connection.input.size() < 2 + length) {
            break;
        }

        const auto now = std::chrono::steady_clock::now();
        if (now >= earliestDeadline(connection)) {
            timeoutConnection(connection);
            return false;
        }
        if (connection.output_bytes >= config_.write_buffer_high_bytes) {
            closeConnection(connection);
            return false;
        }

        Bytes payload(connection.input.begin() + 2,
                      connection.input.begin() + static_cast<std::ptrdiff_t>(2 + length));
        connection.input.erase(connection.input.begin(),
                               connection.input.begin() + static_cast<std::ptrdiff_t>(2 + length));

        const auto response_deadline = connection.read_deadline;
        Bytes response;
        try {
            // 每个解码帧一个 Snowflake requestId，请求/响应两条日志共享该 ID。
            std::optional<logging::RequestScope> request_scope;
            if (logging::debugEnabled()) {
                request_scope.emplace();
            }
            response = dispatcher_->dispatch(payload, connection.id);
        } catch (const SnowflakeError& error) {
            logging::error("racal.protocol",
                           std::string("snowflake request id failed: ") + error.what());
            closeConnection(connection);
            return false;
        } catch (const ParseError&) {
            closeConnection(connection);
            return false;
        }

        Bytes frame;
        try {
            frame = encodeFrame(response);
        } catch (const ParseError&) {
            closeConnection(connection);
            return false;
        }

        PendingOutput pending;
        pending.data = std::move(frame);
        pending.deadline = response_deadline;
        connection.output_bytes += pending.data.size();
        connection.output.push_back(std::move(pending));

        connection.read_deadline = addTimeout(std::chrono::steady_clock::now(), config_.frame_timeout);
        // 每帧响应入队后立即尝试写，内核可写时直接发出，只有 EAGAIN 才积压；
        // 避免整批粘包仅因尚未写出而触发高水位关闭。
        if (!writeConnection(connection)) {
            return false;
        }
        // 达到高水位后暂停读取，低于低水位（高水位一半）后由 writeConnection 恢复。
        if (connection.output_bytes >= config_.write_buffer_high_bytes) {
            connection.reading_enabled = false;
        }
    }

    if (connection.input_closed) {
        if (!connection.input.empty()) {
            closeConnection(connection);
            return false;
        }
        if (connection.output.empty()) {
            closeConnection(connection);
            return false;
        }
    }
    return true;
}

bool Server::writeConnection(Connection& connection) {
    while (!connection.output.empty()) {
        PendingOutput& pending = connection.output.front();
        // 在真正 send 前检查最早绝对期限。
        if (std::chrono::steady_clock::now() >= pending.deadline) {
            timeoutConnection(connection);
            return false;
        }
        const std::size_t remaining = pending.data.size() - pending.offset;
        const ssize_t written =
            ::send(connection.fd, pending.data.data() + pending.offset, remaining, 0);
        if (written > 0) {
            pending.offset += static_cast<std::size_t>(written);
            connection.output_bytes -= static_cast<std::size_t>(written);
            if (pending.offset == pending.data.size()) {
                connection.output.pop_front();
            }
            continue;
        }
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        }
        closeConnection(connection);
        return false;
    }

    const std::size_t low_watermark = config_.write_buffer_high_bytes / 2;
    if (connection.input_closed) {
        connection.reading_enabled = false;
    } else if (!connection.reading_enabled && connection.output_bytes < low_watermark) {
        connection.reading_enabled = true;
    }
    if (connection.output.empty() && connection.input_closed && connection.input.empty()) {
        closeConnection(connection);
        return false;
    }
    return true;
}

void Server::closeConnection(Connection& connection) {
    const int fd = connection.fd;
    connection.fd = -1;
    if (fd >= 0) {
        ::close(fd);
        connections_.erase(fd);
    }
}

void Server::closeAllConnections() {
    std::vector<int> descriptors;
    descriptors.reserve(connections_.size());
    for (const auto& entry : connections_) {
        descriptors.push_back(entry.first);
    }
    for (int fd : descriptors) {
        ::close(fd);
    }
    connections_.clear();
}

void Server::timeoutConnection(Connection& connection) {
    closeConnection(connection);
}

std::chrono::steady_clock::time_point Server::earliestDeadline(
    const Connection& connection) const {
    if (!connection.output.empty()) {
        return std::min(connection.read_deadline, connection.output.front().deadline);
    }
    return connection.read_deadline;
}

void Server::expireDeadlines() {
    const auto now = std::chrono::steady_clock::now();
    std::vector<int> expired;
    for (const auto& entry : connections_) {
        if (now >= earliestDeadline(*entry.second)) {
            expired.push_back(entry.first);
        }
    }
    for (int fd : expired) {
        const auto found = connections_.find(fd);
        if (found != connections_.end()) {
            const int descriptor = found->first;
            ::close(found->second->fd);
            found->second->fd = -1;
            connections_.erase(descriptor);
        }
    }
}

std::chrono::steady_clock::duration Server::nextPollDelay() const {
    const auto now = std::chrono::steady_clock::now();
    auto next = now + std::chrono::seconds(1);
    for (const auto& entry : connections_) {
        next = std::min(next, earliestDeadline(*entry.second));
    }
    if (next <= now) {
        return std::chrono::steady_clock::duration::zero();
    }
    return next - now;
}

void Server::run() {
    if (listener_ < 0) {
        throw ConfigError("服务尚未绑定监听端口");
    }

    const long long timeout_seconds =
        std::chrono::duration_cast<std::chrono::seconds>(config_.frame_timeout).count();
    logging::info("racal.server", "server started listen=" + bound_address_ +
                  " timeout_seconds=" + std::to_string(timeout_seconds) +
                  " head_length=" + std::to_string(config_.head_length) +
                  " max_connections=" + std::to_string(config_.max_connections) +
                  " write_buffer_high_bytes=" +
                  std::to_string(config_.write_buffer_high_bytes));

    while (!stop_requested_.load(std::memory_order_relaxed) && g_signal_stop == 0) {
        expireDeadlines();

        std::vector<pollfd> poll_fds;
        std::vector<int> connection_fds;
        poll_fds.push_back(pollfd{listener_, POLLIN, 0});
        poll_fds.push_back(pollfd{wake_read_, POLLIN, 0});
        connection_fds.reserve(connections_.size());
        for (const auto& entry : connections_) {
            const Connection& connection = *entry.second;
            short events = 0;
            if (!connection.output.empty()) {
                events |= POLLOUT;
            }
            if (connection.reading_enabled && !connection.input_closed) {
                events |= POLLIN;
            }
            poll_fds.push_back(pollfd{entry.first, events, 0});
            connection_fds.push_back(entry.first);
        }

        const auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(nextPollDelay());
        int timeout_ms = static_cast<int>(std::min<long long>(delay.count(), 1000));
        if (timeout_ms < 0) {
            timeout_ms = 0;
        }

        const int ready = ::poll(poll_fds.data(), poll_fds.size(), timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            logging::warn("racal.server",
                          std::string("poll failed: ") + std::strerror(errno));
            break;
        }
        if (ready == 0) {
            continue;
        }

        if ((poll_fds[1].revents & POLLIN) != 0) {
            handleWakeAndStop();
        }
        if ((poll_fds[0].revents & POLLIN) != 0) {
            acceptConnections();
        }

        for (std::size_t index = 0; index < connection_fds.size(); ++index) {
            const int fd = connection_fds[index];
            const short revents = poll_fds[index + 2].revents;
            if (revents == 0) {
                continue;
            }
            auto found = connections_.find(fd);
            if (found == connections_.end()) {
                continue;
            }
            Connection* connection = found->second.get();

            if ((revents & (POLLERR | POLLNVAL)) != 0) {
                closeConnection(*connection);
                continue;
            }

            bool alive = true;
            if ((revents & POLLIN) != 0 || ((revents & POLLHUP) != 0 && !connection->input_closed)) {
                alive = readConnection(*connection);
            }
            if (!alive) {
                continue;
            }

            found = connections_.find(fd);
            if (found == connections_.end()) {
                continue;
            }
            connection = found->second.get();
            if ((revents & POLLOUT) != 0) {
                if (!writeConnection(*connection)) {
                    continue;
                }
            }

            // 写队列恢复可读后继续处理上一次读事件中已缓冲的粘包帧。
            // 半关闭连接没有新的 POLLIN，也必须在这里推进剩余帧。
            found = connections_.find(fd);
            if (found != connections_.end()) {
                connection = found->second.get();
                if ((connection->reading_enabled || connection->input_closed) &&
                    connection->output_bytes < config_.write_buffer_high_bytes &&
                    !connection->input.empty()) {
                    if (!processInput(*connection)) {
                        continue;
                    }
                }
            }
        }
    }

    if (listener_ >= 0) {
        ::close(listener_);
        listener_ = -1;
    }

    // 停止接入后，最多等待 5 秒写完已经排队的响应，然后关闭剩余连接。
    const auto drain_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!connections_.empty() && std::chrono::steady_clock::now() < drain_deadline) {
        std::vector<int> idle;
        for (const auto& entry : connections_) {
            if (entry.second->output.empty()) {
                idle.push_back(entry.first);
            }
        }
        for (int fd : idle) {
            const auto found = connections_.find(fd);
            if (found != connections_.end()) {
                ::close(found->second->fd);
                found->second->fd = -1;
                connections_.erase(fd);
            }
        }
        if (connections_.empty()) {
            break;
        }

        std::vector<pollfd> poll_fds;
        std::vector<int> connection_fds;
        for (const auto& entry : connections_) {
            poll_fds.push_back(pollfd{entry.first, POLLOUT, 0});
            connection_fds.push_back(entry.first);
        }
        const auto remaining = drain_deadline - std::chrono::steady_clock::now();
        int timeout_ms = static_cast<int>(
            std::min<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(remaining).count(),
                                50));
        if (timeout_ms < 0) {
            timeout_ms = 0;
        }
        const int ready = ::poll(poll_fds.data(), poll_fds.size(), timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (ready == 0) {
            continue;
        }
        for (std::size_t index = 0; index < connection_fds.size(); ++index) {
            if ((poll_fds[index].revents & POLLOUT) == 0) {
                continue;
            }
            auto found = connections_.find(connection_fds[index]);
            if (found != connections_.end()) {
                writeConnection(*found->second);
            }
        }
    }

    closeAllConnections();
    logging::info("racal.server", "server stopped");
}

}  // namespace racal
