//! Snowflake ID generator compatible with LDS `SnowflakeId` bit layout.
//!
//! 作者：luodesheng 308189510@qq.com
//! 日期：2026-12-04

use std::fmt;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_EPOCH_UNIX_MILLIS: u64 = 1_704_067_200_000;
pub const DEFAULT_WORKER_ID: u16 = 2;

const WORKER_BITS: u32 = 10;
const SEQUENCE_BITS: u32 = 12;
const TIMESTAMP_SHIFT: u32 = WORKER_BITS + SEQUENCE_BITS;
pub const MAX_WORKER_ID: u16 = (1 << WORKER_BITS) - 1;
const MAX_SEQUENCE: u16 = (1 << SEQUENCE_BITS) - 1;
const MAX_ELAPSED_MILLIS: u64 = (1 << 41) - 1;
const MAX_WAIT: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnowflakeError(&'static str);

impl fmt::Display for SnowflakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for SnowflakeError {}

struct State {
    last_millis: Option<u64>,
    sequence: u16,
}

/// 线程安全的雪花 ID 生成器，节点号必须在同一 ID 空间内保持唯一。
pub struct SnowflakeId {
    worker_id: u16,
    state: Mutex<State>,
}

impl SnowflakeId {
    pub fn default_epoch() -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(DEFAULT_EPOCH_UNIX_MILLIS)
    }

    pub fn new(worker_id: u16) -> Result<Self, SnowflakeError> {
        if worker_id > MAX_WORKER_ID {
            return Err(SnowflakeError("worker ID must be between 0 and 1023"));
        }
        Ok(Self {
            worker_id,
            state: Mutex::new(State {
                last_millis: None,
                sequence: 0,
            }),
        })
    }

    /// 生成正数 ID，布局与 Java 实现一致，为 41 位时间、10 位节点号和 12 位序列。
    pub fn next_id(&self) -> Result<i64, SnowflakeError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let wait_started = Instant::now();

        loop {
            let now = current_millis()?;
            if let Some(last) = state.last_millis {
                if now < last {
                    return Err(SnowflakeError("system clock moved backwards"));
                }
                if now == last && state.sequence == MAX_SEQUENCE {
                    if wait_started.elapsed() >= MAX_WAIT {
                        return Err(SnowflakeError(
                            "Snowflake sequence exhausted before clock advanced",
                        ));
                    }
                    thread::park_timeout(Duration::from_micros(100));
                    continue;
                }
            }

            if Some(now) == state.last_millis {
                state.sequence += 1;
            } else {
                state.sequence = 0;
            }
            state.last_millis = Some(now);

            let id = (now << TIMESTAMP_SHIFT)
                | (u64::from(self.worker_id) << SEQUENCE_BITS)
                | u64::from(state.sequence);
            return i64::try_from(id)
                .map_err(|_| SnowflakeError("Snowflake ID exceeds signed 64-bit range"));
        }
    }

    /// 使用默认纪元，从 ID 中提取发号时间。
    pub fn timestamp_of(id: i64) -> Result<SystemTime, SnowflakeError> {
        Self::timestamp_of_with_epoch(id, Self::default_epoch())
    }

    /// 使用自定义纪元，从 ID 中提取发号时间。
    pub fn timestamp_of_with_epoch(
        id: i64,
        epoch: SystemTime,
    ) -> Result<SystemTime, SnowflakeError> {
        if id < 0 {
            return Err(SnowflakeError("Snowflake ID must be nonnegative"));
        }
        let _epoch_millis = epoch_millis(epoch)?;
        let elapsed_millis = (id as u64) >> TIMESTAMP_SHIFT;
        if elapsed_millis > MAX_ELAPSED_MILLIS {
            return Err(SnowflakeError(
                "Snowflake timestamp is outside the supported range",
            ));
        }
        epoch
            .checked_add(Duration::from_millis(elapsed_millis))
            .ok_or(SnowflakeError("Snowflake timestamp overflows system time"))
    }
}

fn current_millis() -> Result<u64, SnowflakeError> {
    let now = SystemTime::now();
    let elapsed = now
        .duration_since(SnowflakeId::default_epoch())
        .map_err(|_| SnowflakeError("system clock is before the Snowflake epoch"))?;
    let millis = u64::try_from(elapsed.as_millis())
        .map_err(|_| SnowflakeError("system clock is outside the Snowflake range"))?;
    if millis > MAX_ELAPSED_MILLIS {
        return Err(SnowflakeError(
            "system clock is outside the Snowflake range",
        ));
    }
    Ok(millis)
}

fn epoch_millis(epoch: SystemTime) -> Result<u64, SnowflakeError> {
    let millis = epoch
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SnowflakeError("Snowflake epoch must be after Unix epoch"))?
        .as_millis();
    u64::try_from(millis)
        .map_err(|_| SnowflakeError("Snowflake epoch is outside the supported range"))
}
