#include "server.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "error.h"
#include "test_framework.h"
#include "test_helpers.h"

using racal::Bytes;

namespace {

struct TestServer {
    racal::Config config;
    std::unique_ptr<racal::Server> server;
    std::thread thread;

    explicit TestServer(std::chrono::milliseconds timeout = std::chrono::seconds(2),
                        std::size_t head_length = 0, std::size_t max_connections = 4096,
                        std::size_t write_buffer_high_bytes = 65536) {
        config.host = "127.0.0.1";
        config.port = 0;
        config.frame_timeout = timeout;
        config.head_length = head_length;
        config.max_connections = max_connections;
        config.write_buffer_high_bytes = write_buffer_high_bytes;
        auto keys = std::make_shared<racal::ConfiguredMasterKeyProvider>(test::syntheticKeys());
        auto random = std::make_shared<racal::DeterministicKeySource>();
        server = std::make_unique<racal::Server>(config, std::move(keys), std::move(random));
        server->bindAndListen();
        thread = std::thread([this]() { server->run(); });
    }

    ~TestServer() {
        server->requestStop();
        if (thread.joinable()) {
            thread.join();
        }
    }

    uint16_t port() const { return server->port(); }
};

int connectTo(uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        throw test::Failure(__FILE__, __LINE__, "socket 创建失败");
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(fd);
        throw test::Failure(__FILE__, __LINE__, "connect 失败");
    }
    return fd;
}

void sendAll(int fd, const Bytes& data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t written = ::send(fd, data.data() + sent, data.size() - sent, 0);
        if (written <= 0) {
            throw test::Failure(__FILE__, __LINE__, "send 失败");
        }
        sent += static_cast<std::size_t>(written);
    }
}

Bytes frame(const Bytes& payload) {
    Bytes out;
    out.reserve(2 + payload.size());
    out.push_back(static_cast<uint8_t>((payload.size() >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(payload.size() & 0xFF));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

void sendFrame(int fd, const std::string& text) {
    sendAll(fd, frame(Bytes(text.begin(), text.end())));
}

bool waitReadable(int fd, int timeout_ms) {
    pollfd descriptor{fd, POLLIN, 0};
    return ::poll(&descriptor, 1, timeout_ms) > 0;
}

Bytes readFrame(int fd, int timeout_ms = 2000) {
    if (!waitReadable(fd, timeout_ms)) {
        throw test::Failure(__FILE__, __LINE__, "读取响应超时");
    }
    uint8_t header[2];
    std::size_t filled = 0;
    while (filled < 2) {
        const ssize_t read_size = ::recv(fd, header + filled, 2 - filled, 0);
        if (read_size <= 0) {
            throw test::Failure(__FILE__, __LINE__, "连接提前关闭");
        }
        filled += static_cast<std::size_t>(read_size);
    }
    const std::size_t length = (static_cast<std::size_t>(header[0]) << 8) | header[1];
    Bytes payload(length);
    filled = 0;
    while (filled < length) {
        const ssize_t read_size = ::recv(fd, payload.data() + filled, length - filled, 0);
        if (read_size <= 0) {
            throw test::Failure(__FILE__, __LINE__, "连接提前关闭");
        }
        filled += static_cast<std::size_t>(read_size);
    }
    return payload;
}

bool waitClosed(int fd, int timeout_ms = 2000) {
    const auto start = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() - start < std::chrono::milliseconds(timeout_ms)) {
        pollfd descriptor{fd, POLLIN, 0};
        const int ready = ::poll(&descriptor, 1, 20);
        if (ready <= 0) {
            continue;
        }
        uint8_t byte = 0;
        const ssize_t read_size = ::recv(fd, &byte, 1, 0);
        if (read_size == 0) {
            return true;
        }
        if (read_size < 0 && (errno == ECONNRESET || errno == EPIPE)) {
            return true;
        }
        if (read_size > 0) {
            return false;
        }
    }
    return false;
}

std::string ascii(const Bytes& value) {
    return std::string(value.begin(), value.end());
}

}  // namespace

TEST(tcp_handshake_errors_and_continue_on_same_connection) {
    TestServer server;
    const int fd = connectTo(server.port());
    sendFrame(fd, "NC");
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("ND00"));
    sendFrame(fd, "ZZ");
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("Z[15"));
    sendFrame(fd, "A0");
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("A115"));
    sendFrame(fd, "A6999");
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("A715"));
    sendFrame(fd, "NO");
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("NP00"));
    ::close(fd);
}

TEST(tcp_splits_and_coalesces_frames) {
    TestServer server;
    const int fd = connectTo(server.port());

    const Bytes single = frame(Bytes{'N', 'C'});
    for (uint8_t byte : single) {
        sendAll(fd, Bytes{byte});
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("ND00"));

    Bytes combined = frame(Bytes{'N', 'C'});
    const Bytes second = frame(Bytes{'N', 'O'});
    combined.insert(combined.end(), second.begin(), second.end());
    sendAll(fd, combined);
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("ND00"));
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("NP00"));
    ::close(fd);
}

TEST(tcp_zero_oversized_and_missing_command_close_connection) {
    TestServer server;

    {
        const int fd = connectTo(server.port());
        sendAll(fd, Bytes{0x00, 0x00});
        REQUIRE(waitClosed(fd));
        ::close(fd);
    }
    {
        const int fd = connectTo(server.port());
        sendAll(fd, Bytes{0xFF, 0xFF});
        REQUIRE(waitClosed(fd));
        ::close(fd);
    }
    {
        const int fd = connectTo(server.port());
        sendAll(fd, Bytes{0x80, 0x00});
        REQUIRE(waitClosed(fd));
        ::close(fd);
    }
    {
        const int fd = connectTo(server.port());
        sendFrame(fd, "N");
        REQUIRE(waitClosed(fd));
        ::close(fd);
    }
}

TEST(tcp_head_length_is_echoed_as_raw_bytes) {
    TestServer server(std::chrono::seconds(2), 4);
    const int fd = connectTo(server.port());
    Bytes payload{0x00, 0xFF, 'A', 'B', 'N', 'C'};
    sendAll(fd, frame(payload));
    const Bytes expected{0x00, 0xFF, 'A', 'B', 'N', 'D', '0', '0'};
    REQUIRE_EQ(readFrame(fd), expected);
    ::close(fd);
}

TEST(tcp_half_close_flushes_pending_response) {
    TestServer server;
    const int fd = connectTo(server.port());
    sendFrame(fd, "NC");
    ::shutdown(fd, SHUT_WR);
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("ND00"));
    REQUIRE(waitClosed(fd));
    ::close(fd);
}

TEST(tcp_idle_connection_times_out) {
    TestServer server(std::chrono::milliseconds(300));
    const int fd = connectTo(server.port());
    const auto start = std::chrono::steady_clock::now();
    REQUIRE(waitClosed(fd, 2000));
    const auto elapsed = std::chrono::steady_clock::now() - start;
    REQUIRE(elapsed >= std::chrono::milliseconds(150));
    ::close(fd);
}

TEST(tcp_fragmented_header_does_not_extend_deadline) {
    TestServer server(std::chrono::milliseconds(1000));
    const int fd = connectTo(server.port());
    sendAll(fd, Bytes{0x00});
    std::this_thread::sleep_for(std::chrono::milliseconds(700));
    sendAll(fd, Bytes{0x02});
    const auto start = std::chrono::steady_clock::now();
    REQUIRE(waitClosed(fd, 1500));
    const auto elapsed = std::chrono::steady_clock::now() - start;
    REQUIRE(elapsed < std::chrono::milliseconds(600));
    ::close(fd);
}

TEST(tcp_connection_limit_rejects_overflow_and_recovers) {
    TestServer server(std::chrono::seconds(2), 0, 1);
    const int first = connectTo(server.port());
    sendFrame(first, "NC");
    REQUIRE_EQ(ascii(readFrame(first)), std::string("ND00"));

    const int overflow = connectTo(server.port());
    REQUIRE(waitClosed(overflow));
    ::close(overflow);

    sendFrame(first, "NO");
    ::shutdown(first, SHUT_WR);
    REQUIRE_EQ(ascii(readFrame(first)), std::string("NP00"));
    REQUIRE(waitClosed(first));
    ::close(first);

    const int replacement = connectTo(server.port());
    sendFrame(replacement, "NC");
    REQUIRE_EQ(ascii(readFrame(replacement)), std::string("ND00"));
    ::close(replacement);
}

TEST(tcp_accepts_maximum_frame_payload) {
    TestServer server;
    const int fd = connectTo(server.port());
    Bytes payload{'N', 'C'};
    payload.resize(32767, 0);
    sendAll(fd, frame(payload));
    REQUIRE_EQ(ascii(readFrame(fd)), std::string("ND00"));
    ::close(fd);
}

TEST(tcp_concurrent_connections_are_independent) {
    TestServer server;
    std::vector<std::thread> threads;
    std::atomic<int> failures{0};
    for (int index = 0; index < 4; ++index) {
        threads.emplace_back([&server, &failures]() {
            try {
                const int fd = connectTo(server.port());
                for (int round = 0; round < 5; ++round) {
                    sendFrame(fd, "NC");
                    if (ascii(readFrame(fd)) != "ND00") {
                        failures.fetch_add(1);
                    }
                }
                ::close(fd);
            } catch (...) {
                failures.fetch_add(1);
            }
        });
    }
    for (std::thread& thread : threads) {
        thread.join();
    }
    REQUIRE_EQ(failures.load(), 0);
}

TEST(tcp_sticky_batch_flushes_each_response_before_high_watermark) {
    // 低水位远小于整批响应：Java 每帧 writeAndFlush，不会因同一批粘包积压而关闭。
    TestServer server(std::chrono::seconds(2), 0, 4096, 1024);
    const int fd = connectTo(server.port());
    Bytes batch;
    constexpr int kFrames = 400;
    for (int index = 0; index < kFrames; ++index) {
        const Bytes packet = frame(Bytes{'N', 'C'});
        batch.insert(batch.end(), packet.begin(), packet.end());
    }
    sendAll(fd, batch);
    for (int index = 0; index < kFrames; ++index) {
        REQUIRE_EQ(ascii(readFrame(fd, 5000)), std::string("ND00"));
    }
    ::close(fd);
}

TEST(tcp_port_override_takes_precedence) {
    const int probe = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(probe >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = 0;
    ::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    REQUIRE(::bind(probe, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    socklen_t length = sizeof(address);
    REQUIRE(::getsockname(probe, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    const uint16_t free_port = ntohs(address.sin_port);
    ::close(probe);

    racal::Config config;
    config.host = "127.0.0.1";
    config.port = 1;
    config.port_override = free_port;
    auto keys = std::make_shared<racal::ConfiguredMasterKeyProvider>(test::syntheticKeys());
    auto random = std::make_shared<racal::DeterministicKeySource>();
    racal::Server server(config, std::move(keys), std::move(random));
    server.bindAndListen();
    REQUIRE_EQ(server.port(), free_port);
}

TEST(tcp_half_close_sticky_batch_is_processed_under_low_watermark) {
    TestServer server(std::chrono::seconds(2), 0, 4096, 1024);
    const int fd = connectTo(server.port());
    Bytes batch;
    constexpr int kFrames = 400;
    for (int index = 0; index < kFrames; ++index) {
        const Bytes packet = frame(Bytes{'N', 'O'});
        batch.insert(batch.end(), packet.begin(), packet.end());
    }
    sendAll(fd, batch);
    ::shutdown(fd, SHUT_WR);
    for (int index = 0; index < kFrames; ++index) {
        REQUIRE_EQ(ascii(readFrame(fd, 5000)), std::string("NP00"));
    }
    REQUIRE(waitClosed(fd, 5000));
    ::close(fd);
}
