#include "commands/internal.h"

namespace racal::commands {

Bytes handleHandshake(const RequestFrame&) {
    // NC / NO：握手与心跳，直接成功且没有结果体。
    return {};
}

}  // namespace racal::commands
