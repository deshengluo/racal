#include "random_source.h"

#include <cerrno>
#include <cstdio>
#include <random>
#include <stdexcept>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include "error.h"

namespace racal {

SecureRandomKeySource::SecureRandomKeySource() {
#if !defined(_WIN32)
    fd_ = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
#endif
}

SecureRandomKeySource::~SecureRandomKeySource() {
#if !defined(_WIN32)
    if (fd_ >= 0) {
        ::close(fd_);
    }
#endif
}

Bytes SecureRandomKeySource::bytes(std::size_t size) {
    Bytes out(size);
    if (size == 0) {
        return out;
    }

#if defined(_WIN32)
    // Windows 下使用系统加密随机源。
    HCRYPTPROV provider = 0;
    if (!CryptAcquireContext(&provider, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        throw CommandError("system random source failed");
    }
    const bool ok = CryptGenRandom(provider, static_cast<DWORD>(size), out.data()) != 0;
    CryptReleaseContext(provider, 0);
    if (!ok) {
        throw CommandError("system random source failed");
    }
#else
    std::size_t filled = 0;
    while (filled < size) {
        const ssize_t read_size = ::read(fd_, out.data() + filled, size - filled);
        if (read_size > 0) {
            filled += static_cast<std::size_t>(read_size);
            continue;
        }
        if (read_size < 0 && errno == EINTR) {
            continue;
        }
        // 极少数平台无法读取 /dev/urandom 时退回标准随机设备。
        std::random_device fallback;
        for (std::size_t index = filled; index < size; ++index) {
            out[index] = static_cast<uint8_t>(fallback());
        }
        break;
    }
#endif
    return out;
}

Bytes DeterministicKeySource::bytes(std::size_t size) {
    std::lock_guard<std::mutex> lock(mutex_);
    Bytes out;
    out.reserve(size);
    for (std::size_t index = 0; index < size; ++index) {
        out.push_back(static_cast<uint8_t>((state_ * 73 + 41) % 256));
        state_ += 1;
    }
    return out;
}

}  // namespace racal
