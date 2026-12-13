//! Minimal stdout logger.
//!
//! Reports lifecycle events and request metadata.
//! 默认级别为 INFO，可由 TOML 配置、环境变量或命令行参数覆盖。
//!
//! 作者：luodesheng 308189510@qq.com
//! 日期：2026-12-04

use std::cell::Cell;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::panic::Location;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use crate::snowflake::{self, SnowflakeId};

const UNINIT_LEVEL: u8 = u8::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    #[default]
    Info = 2,
    Warn = 3,
    Error = 4,
    Off = 5,
}

impl LogLevel {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            "off" => Ok(Self::Off),
            _ => Err(Error::config(
                "logging.level must be one of trace, debug, info, warn, error, off",
            )),
        }
    }

    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Trace,
            1 => Self::Debug,
            2 => Self::Info,
            3 => Self::Warn,
            4 => Self::Error,
            5 => Self::Off,
            _ => Self::Info,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => " INFO",
            Self::Warn => " WARN",
            Self::Error | Self::Off => "ERROR",
        }
    }
}

struct RequestIdState {
    worker_id: Option<u16>,
    generator: Option<SnowflakeId>,
}

static LOG_LEVEL: AtomicU8 = AtomicU8::new(UNINIT_LEVEL);
static REQUEST_IDS: Mutex<RequestIdState> = Mutex::new(RequestIdState {
    worker_id: None,
    generator: None,
});
static LOCAL_TZ: OnceLock<TimeZone> = OnceLock::new();

thread_local! {
    /// Current request ID for DEBUG trace lines emitted while handling one frame.
    static CURRENT_REQUEST_ID: Cell<Option<i64>> = const { Cell::new(None) };
}

pub fn init(level: LogLevel, worker_id: u16) {
    set_level(level);
    set_worker_id(worker_id);
}

pub fn set_level(level: LogLevel) {
    LOG_LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn level() -> LogLevel {
    let raw = LOG_LEVEL.load(Ordering::Relaxed);
    if raw != UNINIT_LEVEL {
        return LogLevel::from_u8(raw);
    }
    let resolved = std::env::var("HSM_LOG_LEVEL")
        .ok()
        .and_then(|value| LogLevel::parse(&value).ok())
        .unwrap_or(LogLevel::Info);
    let _ = LOG_LEVEL.compare_exchange(
        UNINIT_LEVEL,
        resolved as u8,
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
    LogLevel::from_u8(LOG_LEVEL.load(Ordering::Relaxed))
}

pub fn is_enabled(msg_level: LogLevel) -> bool {
    msg_level != LogLevel::Off && level() <= msg_level
}

pub fn debug_enabled() -> bool {
    is_enabled(LogLevel::Debug)
}

pub fn set_worker_id(worker_id: u16) {
    let clamped = worker_id.min(snowflake::MAX_WORKER_ID);
    let mut state = REQUEST_IDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.worker_id = Some(clamped);
    state.generator =
        Some(SnowflakeId::new(clamped).expect("configured Snowflake worker ID is valid"));
}

pub(crate) fn next_request_id() -> i64 {
    let mut state = REQUEST_IDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.generator.is_none() {
        let worker_id = state.worker_id.unwrap_or_else(|| {
            std::env::var("HSM_WORKER_ID")
                .ok()
                .and_then(|value| value.parse::<u16>().ok())
                .filter(|value| *value <= snowflake::MAX_WORKER_ID)
                .unwrap_or(snowflake::DEFAULT_WORKER_ID)
        });
        state.worker_id = Some(worker_id);
        state.generator =
            Some(SnowflakeId::new(worker_id).expect("configured Snowflake worker ID is valid"));
    }
    state
        .generator
        .as_ref()
        .expect("Snowflake generator initialized")
        .next_id()
        .expect("cannot generate a Snowflake request ID")
}

#[track_caller]
pub fn trace(logger: &str, message: &str) {
    if is_enabled(LogLevel::Trace) {
        write_line(
            io::stdout().lock(),
            LogLevel::Trace,
            None,
            logger,
            format_args!("{message}"),
        );
    }
}

#[track_caller]
pub fn debug(logger: &str, message: &str) {
    if is_enabled(LogLevel::Debug) {
        write_line(
            io::stdout().lock(),
            LogLevel::Debug,
            None,
            logger,
            format_args!("{message}"),
        );
    }
}

#[track_caller]
pub fn info(logger: &str, message: &str) {
    if is_enabled(LogLevel::Info) {
        write_line(
            io::stdout().lock(),
            LogLevel::Info,
            None,
            logger,
            format_args!("{message}"),
        );
    }
}

#[track_caller]
pub fn warn(logger: &str, message: &str) {
    if is_enabled(LogLevel::Warn) {
        write_line(
            io::stdout().lock(),
            LogLevel::Warn,
            None,
            logger,
            format_args!("{message}"),
        );
    }
}

#[track_caller]
pub fn error(logger: &str, message: &str) {
    if is_enabled(LogLevel::Error) {
        write_line(
            io::stdout().lock(),
            LogLevel::Error,
            None,
            logger,
            format_args!("{message}"),
        );
    }
}

/// 启动配置加载失败时强制输出错误日志，避免被 `HSM_LOG_LEVEL=off` 静默吞掉。
#[track_caller]
pub fn error_always(logger: &str, message: &str) {
    write_line(
        io::stdout().lock(),
        LogLevel::Error,
        None,
        logger,
        format_args!("{message}"),
    );
}

#[track_caller]
pub(crate) fn debug_request(logger: &str, request_id: i64, message: fmt::Arguments<'_>) {
    if is_enabled(LogLevel::Debug) {
        write_line(
            io::stdout().lock(),
            LogLevel::Debug,
            Some(request_id),
            logger,
            message,
        );
    }
}

/// Run one synchronous request under a request ID so deeper layers
/// (commands, crypto) can emit correlated DEBUG trace lines.
pub(crate) fn with_request_id<T>(request_id: i64, run: impl FnOnce() -> T) -> T {
    struct Scope {
        previous: Option<i64>,
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            CURRENT_REQUEST_ID.with(|cell| cell.set(self.previous));
        }
    }

    let previous = CURRENT_REQUEST_ID.with(|cell| cell.replace(Some(request_id)));
    let _scope = Scope { previous };
    run()
}

/// TRACE line bound to the current request, when one is active.
///
/// Enabling TRACE can print cipher keys, IVs, plaintext and ciphertext to stdout;
/// keep it disabled outside isolated debugging sessions.
#[track_caller]
pub(crate) fn trace_trace(logger: &str, message: fmt::Arguments<'_>) {
    if is_enabled(LogLevel::Trace) {
        let request_id = CURRENT_REQUEST_ID.with(Cell::get);
        write_line(
            io::stdout().lock(),
            LogLevel::Trace,
            request_id,
            logger,
            message,
        );
    }
}

/// DEBUG trace line bound to the current request, when one is active.
///
/// Enabling DEBUG can print message bodies, keys and plaintext to stdout;
/// keep it disabled outside isolated debugging sessions.
#[track_caller]
pub(crate) fn debug_trace(logger: &str, message: fmt::Arguments<'_>) {
    if is_enabled(LogLevel::Debug) {
        let request_id = CURRENT_REQUEST_ID.with(Cell::get);
        write_line(
            io::stdout().lock(),
            LogLevel::Debug,
            request_id,
            logger,
            message,
        );
    }
}

#[track_caller]
fn write_line(
    mut output: impl Write,
    msg_level: LogLevel,
    request_id: Option<i64>,
    logger: &str,
    message: fmt::Arguments<'_>,
) {
    let thread = std::thread::current();
    let thread_name = thread.name().unwrap_or("main");
    let source_line = Location::caller().line();
    let line = format_line_with_tz(
        local_timezone(),
        SystemTime::now(),
        msg_level,
        request_id,
        thread_name,
        logger,
        source_line,
        message,
    );
    let _ = output.write_all(line.as_bytes());
}

fn format_line_with_tz(
    tz: &TimeZone,
    now: SystemTime,
    msg_level: LogLevel,
    request_id: Option<i64>,
    thread_name: &str,
    logger: &str,
    source_line: u32,
    message: fmt::Arguments<'_>,
) -> String {
    let logger_name = if logger.is_empty() { "racal" } else { logger };
    let stamp = format_timestamp(now, tz);
    match request_id {
        Some(id) => format!(
            "{stamp} {} [{id} {thread_name}] {logger_name}:{source_line} - {message}\n",
            msg_level.label()
        ),
        None => format!(
            "{stamp} {} [ {thread_name}] {logger_name}:{source_line} - {message}\n",
            msg_level.label()
        ),
    }
}

fn format_timestamp(now: SystemTime, tz: &TimeZone) -> String {
    let (utc_secs, millis) = match now.duration_since(UNIX_EPOCH) {
        Ok(duration) => (duration.as_secs() as i64, duration.subsec_millis()),
        Err(error) => {
            let duration = error.duration();
            let secs = duration.as_secs() as i64;
            let subsec = duration.subsec_millis();
            if subsec == 0 {
                (-secs, 0)
            } else {
                (-secs - 1, 1_000 - subsec)
            }
        }
    };
    let offset_secs = i64::from(tz.offset_at(utc_secs));
    let local_secs = utc_secs + offset_secs;
    let days = local_secs.div_euclid(86_400);
    let day_seconds = local_secs.rem_euclid(86_400);
    let (year, month, day) = calendar_date(days);
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    format!(
        "{:02}{month:02}{day:02} {hour:02}:{minute:02}:{second:02}.{millis:03}",
        year % 100
    )
}

fn calendar_date(days_since_epoch: i64) -> (i64, i64, i64) {
    // 使用公历 400 年周期换算，避免引入日期时间运行依赖。
    let adjusted_days = days_since_epoch + 719_468;
    let era = if adjusted_days >= 0 {
        adjusted_days
    } else {
        adjusted_days - 146_096
    } / 146_097;
    let day_of_era = adjusted_days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = month_part + if month_part < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u8) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let adjusted_year = year - i64::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn local_timezone() -> &'static TimeZone {
    LOCAL_TZ.get_or_init(TimeZone::detect_local)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TimeZone {
    Fixed(i32),
    Posix(PosixTz),
    Tzif(TzifData),
}

impl TimeZone {
    fn detect_local() -> Self {
        if let Some(tz_var) = std::env::var_os("TZ") {
            let tz_str = tz_var.to_string_lossy();
            let spec = tz_str.strip_prefix(':').unwrap_or(&tz_str);
            if spec.is_empty() {
                return Self::Fixed(0);
            }
            if spec.starts_with('/') {
                if let Ok(bytes) = fs::read(spec) {
                    if let Some(tzif) = TzifData::parse(&bytes) {
                        return Self::Tzif(tzif);
                    }
                }
                return Self::Fixed(0);
            }
            if !spec.contains("..") {
                for base in [
                    "/usr/share/zoneinfo",
                    "/var/db/timezone/zoneinfo",
                    "/etc/zoneinfo",
                ] {
                    let path = Path::new(base).join(spec);
                    if let Ok(bytes) = fs::read(path) {
                        if let Some(tzif) = TzifData::parse(&bytes) {
                            return Self::Tzif(tzif);
                        }
                    }
                }
            }
            if let Some(posix) = PosixTz::parse(spec) {
                return Self::Posix(posix);
            }
            return Self::Fixed(0);
        }

        if let Ok(bytes) = fs::read("/etc/localtime") {
            if let Some(tzif) = TzifData::parse(&bytes) {
                return Self::Tzif(tzif);
            }
        }
        if let Ok(text) = fs::read_to_string("/etc/TZ") {
            if let Some(posix) = PosixTz::parse(text.trim()) {
                return Self::Posix(posix);
            }
        }
        Self::Fixed(0)
    }

    fn offset_at(&self, utc_secs: i64) -> i32 {
        match self {
            Self::Fixed(offset) => *offset,
            Self::Posix(posix) => posix.offset_at(utc_secs),
            Self::Tzif(tzif) => tzif.offset_at(utc_secs),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TtInfo {
    utoff: i32,
    is_dst: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TzifData {
    transitions: Vec<i64>,
    type_indices: Vec<u8>,
    types: Vec<TtInfo>,
    footer: Option<PosixTz>,
}

impl TzifData {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 44 || &bytes[0..4] != b"TZif" {
            return None;
        }
        let version = bytes[4];
        let isutcnt = read_be_u32(bytes, 20)? as usize;
        let isstdcnt = read_be_u32(bytes, 24)? as usize;
        let leapcnt = read_be_u32(bytes, 28)? as usize;
        let timecnt = read_be_u32(bytes, 32)? as usize;
        let typecnt = read_be_u32(bytes, 36)? as usize;
        let charcnt = read_be_u32(bytes, 40)? as usize;

        if version == 0 {
            return Self::parse_body(bytes, 44, false, isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt);
        }

        // v2/v3: skip v1 block and parse 64-bit v2/v3 block.
        let v1_data_len = timecnt
            .checked_mul(5)?
            .checked_add(typecnt.checked_mul(6)?)?
            .checked_add(charcnt)?
            .checked_add(leapcnt.checked_mul(8)?)?
            .checked_add(isstdcnt)?
            .checked_add(isutcnt)?;
        let v2_header = 44usize.checked_add(v1_data_len)?;
        let v2_body = v2_header.checked_add(44)?;
        if bytes.get(v2_header..v2_header + 4)? != b"TZif" {
            return None;
        }
        let isutcnt2 = read_be_u32(bytes, v2_header + 20)? as usize;
        let isstdcnt2 = read_be_u32(bytes, v2_header + 24)? as usize;
        let leapcnt2 = read_be_u32(bytes, v2_header + 28)? as usize;
        let timecnt2 = read_be_u32(bytes, v2_header + 32)? as usize;
        let typecnt2 = read_be_u32(bytes, v2_header + 36)? as usize;
        let charcnt2 = read_be_u32(bytes, v2_header + 40)? as usize;
        Self::parse_body(
            bytes,
            v2_body,
            true,
            isutcnt2,
            isstdcnt2,
            leapcnt2,
            timecnt2,
            typecnt2,
            charcnt2,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_body(
        bytes: &[u8],
        offset: usize,
        is_64bit: bool,
        isutcnt: usize,
        isstdcnt: usize,
        leapcnt: usize,
        timecnt: usize,
        typecnt: usize,
        charcnt: usize,
    ) -> Option<Self> {
        if typecnt == 0 {
            return None;
        }
        let time_size = if is_64bit { 8 } else { 4 };
        let leap_size = if is_64bit { 12 } else { 8 };
        let body_len = timecnt
            .checked_mul(time_size + 1)?
            .checked_add(typecnt.checked_mul(6)?)?
            .checked_add(charcnt)?
            .checked_add(leapcnt.checked_mul(leap_size)?)?
            .checked_add(isstdcnt)?
            .checked_add(isutcnt)?;
        if offset.checked_add(body_len)? > bytes.len() {
            return None;
        }

        let mut pos = offset;
        let mut transitions = Vec::with_capacity(timecnt);
        for _ in 0..timecnt {
            let t = if is_64bit {
                read_be_i64(bytes, pos)?
            } else {
                i64::from(read_be_i32(bytes, pos)?)
            };
            transitions.push(t);
            pos += time_size;
        }

        let type_indices = bytes.get(pos..pos + timecnt)?.to_vec();
        pos += timecnt;

        let mut types = Vec::with_capacity(typecnt);
        for _ in 0..typecnt {
            let utoff = read_be_i32(bytes, pos)?;
            let is_dst = *bytes.get(pos + 4)? != 0;
            types.push(TtInfo { utoff, is_dst });
            pos += 6;
        }
        if type_indices.iter().any(|&idx| usize::from(idx) >= types.len()) {
            return None;
        }

        pos = pos
            .checked_add(charcnt)?
            .checked_add(leapcnt.checked_mul(leap_size)?)?
            .checked_add(isstdcnt)?
            .checked_add(isutcnt)?;

        let footer = if is_64bit {
            bytes.get(pos..).and_then(|tail| {
                let text = std::str::from_utf8(tail).ok()?;
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    PosixTz::parse(trimmed)
                }
            })
        } else {
            None
        };

        Some(Self {
            transitions,
            type_indices,
            types,
            footer,
        })
    }

    fn offset_at(&self, utc_secs: i64) -> i32 {
        if self.transitions.is_empty() {
            if let Some(footer) = &self.footer {
                return footer.offset_at(utc_secs);
            }
            return self.types[0].utoff;
        }
        if utc_secs < self.transitions[0] {
            return self
                .types
                .iter()
                .find(|info| !info.is_dst)
                .unwrap_or(&self.types[0])
                .utoff;
        }
        if let Some(&last) = self.transitions.last() {
            if utc_secs >= last {
                if let Some(footer) = &self.footer {
                    return footer.offset_at(utc_secs);
                }
            }
        }
        let idx = self.transitions.partition_point(|&t| t <= utc_secs) - 1;
        let type_idx = usize::from(self.type_indices[idx]);
        self.types[type_idx].utoff
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DstRule {
    JulianZeroBased(i64),
    JulianOneBased(i64),
    MonthWeekDay { month: u8, week: u8, weekday: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DstTransition {
    rule: DstRule,
    time_secs: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PosixTz {
    std_offset: i32,
    dst: Option<(i32, DstTransition, DstTransition)>,
}

impl PosixTz {
    fn parse(input: &str) -> Option<Self> {
        let mut cursor = input.trim();
        if cursor.is_empty() {
            return None;
        }
        cursor = parse_tz_abbr(cursor)?;
        let (std_offset, rest) = parse_posix_offset(cursor)?;
        if rest.is_empty() {
            return Some(Self {
                std_offset,
                dst: None,
            });
        }
        let rest = parse_tz_abbr(rest)?;
        let (dst_offset, rest) = if rest.starts_with(',') {
            (std_offset + 3_600, rest)
        } else {
            parse_posix_offset(rest)?
        };
        let rest = rest.strip_prefix(',')?;
        let (start_rule, rest) = rest.split_once(',')?;
        let start = parse_dst_transition(start_rule)?;
        let end = parse_dst_transition(rest)?;
        Some(Self {
            std_offset,
            dst: Some((dst_offset, start, end)),
        })
    }

    fn offset_at(&self, utc_secs: i64) -> i32 {
        let Some((dst_offset, start, end)) = self.dst else {
            return self.std_offset;
        };
        let approx_days = (utc_secs + i64::from(self.std_offset)).div_euclid(86_400);
        let (year, _, _) = calendar_date(approx_days);
        let start_utc = transition_utc(year, start, self.std_offset);
        let end_utc = transition_utc(year, end, dst_offset);
        let in_dst = if start_utc < end_utc {
            utc_secs >= start_utc && utc_secs < end_utc
        } else {
            utc_secs >= start_utc || utc_secs < end_utc
        };
        if in_dst {
            dst_offset
        } else {
            self.std_offset
        }
    }
}

fn transition_utc(year: i64, transition: DstTransition, active_offset: i32) -> i64 {
    let jan1_days = days_from_civil(year, 1, 1);
    let day = match transition.rule {
        DstRule::JulianZeroBased(n) => jan1_days + n,
        DstRule::JulianOneBased(j) => {
            let extra = i64::from(is_leap_year(year) && j > 59);
            jan1_days + (j - 1) + extra
        }
        DstRule::MonthWeekDay {
            month,
            week,
            weekday,
        } => {
            let first_days = days_from_civil(year, i64::from(month), 1);
            // 1970-01-01 was Thursday (weekday 4, Sunday = 0).
            let first_wday = (first_days + 4).rem_euclid(7) as u8;
            let delta = (i64::from(weekday) - i64::from(first_wday)).rem_euclid(7);
            let mut dom = 1 + delta + i64::from(week - 1) * 7;
            let month_len = days_in_month(year, month);
            if week == 5 || dom > month_len {
                while dom + 7 <= month_len {
                    dom += 7;
                }
                while dom > month_len {
                    dom -= 7;
                }
            }
            days_from_civil(year, i64::from(month), dom)
        }
    };
    day * 86_400 + i64::from(transition.time_secs) - i64::from(active_offset)
}

fn parse_tz_abbr(input: &str) -> Option<&str> {
    if let Some(after_open) = input.strip_prefix('<') {
        let close = after_open.find('>')?;
        if close < 3 {
            return None;
        }
        return Some(&after_open[close + 1..]);
    }
    let len = input
        .bytes()
        .take_while(|byte| byte.is_ascii_alphabetic())
        .count();
    if len < 3 {
        return None;
    }
    Some(&input[len..])
}

fn parse_posix_offset(input: &str) -> Option<(i32, &str)> {
    let (sign, rest) = if let Some(r) = input.strip_prefix('+') {
        (-1, r)
    } else if let Some(r) = input.strip_prefix('-') {
        (1, r)
    } else {
        (-1, input)
    };
    let (secs, tail) = parse_hms_duration(rest)?;
    Some((sign * secs, tail))
}

fn parse_hms_duration(input: &str) -> Option<(i32, &str)> {
    let (hours, mut rest) = parse_uint_prefix(input)?;
    let mut mins = 0i32;
    let mut secs = 0i32;
    if let Some(after_colon) = rest.strip_prefix(':') {
        let (m, r) = parse_uint_prefix(after_colon)?;
        mins = m;
        rest = r;
        if let Some(after_second_colon) = rest.strip_prefix(':') {
            let (s, r2) = parse_uint_prefix(after_second_colon)?;
            secs = s;
            rest = r2;
        }
    }
    Some((hours * 3_600 + mins * 60 + secs, rest))
}

fn parse_uint_prefix(input: &str) -> Option<(i32, &str)> {
    let len = input.bytes().take_while(|byte| byte.is_ascii_digit()).count();
    if len == 0 {
        return None;
    }
    let value: i32 = input[..len].parse().ok()?;
    Some((value, &input[len..]))
}

fn parse_dst_transition(input: &str) -> Option<DstTransition> {
    let (rule_str, time_secs) = match input.split_once('/') {
        Some((rule, time_str)) => {
            let (sign, raw_time) = if let Some(r) = time_str.strip_prefix('-') {
                (-1, r)
            } else if let Some(r) = time_str.strip_prefix('+') {
                (1, r)
            } else {
                (1, time_str)
            };
            let (secs, tail) = parse_hms_duration(raw_time)?;
            if !tail.is_empty() {
                return None;
            }
            (rule, sign * secs)
        }
        None => (input, 2 * 3_600),
    };

    let rule = if let Some(body) = rule_str.strip_prefix('M') {
        let mut parts = body.split('.');
        let month: u8 = parts.next()?.parse().ok()?;
        let week: u8 = parts.next()?.parse().ok()?;
        let weekday: u8 = parts.next()?.parse().ok()?;
        if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=5).contains(&week) || weekday > 6 {
            return None;
        }
        DstRule::MonthWeekDay {
            month,
            week,
            weekday,
        }
    } else if let Some(body) = rule_str.strip_prefix('J') {
        let day: i64 = body.parse().ok()?;
        if !(1..=365).contains(&day) {
            return None;
        }
        DstRule::JulianOneBased(day)
    } else {
        let day: i64 = rule_str.parse().ok()?;
        if !(0..=365).contains(&day) {
            return None;
        }
        DstRule::JulianZeroBased(day)
    };
    Some(DstTransition { rule, time_secs })
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(slice))
}

fn read_be_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(i32::from_be_bytes(slice))
}

fn read_be_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    let slice: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(i64::from_be_bytes(slice))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn parses_all_log_levels_and_rejects_invalid() {
        assert_eq!(LogLevel::parse("TRACE").unwrap(), LogLevel::Trace);
        assert_eq!(LogLevel::parse("debug").unwrap(), LogLevel::Debug);
        assert_eq!(LogLevel::parse(" Info ").unwrap(), LogLevel::Info);
        assert_eq!(LogLevel::parse("WARN").unwrap(), LogLevel::Warn);
        assert_eq!(LogLevel::parse("error").unwrap(), LogLevel::Error);
        assert_eq!(LogLevel::parse("OFF").unwrap(), LogLevel::Off);
        assert!(LogLevel::parse("verbose").is_err());
    }

    #[test]
    fn request_scope_restores_previous_id() {
        assert_eq!(CURRENT_REQUEST_ID.with(Cell::get), None);
        with_request_id(7, || {
            assert_eq!(CURRENT_REQUEST_ID.with(Cell::get), Some(7));
            with_request_id(9, || {
                assert_eq!(CURRENT_REQUEST_ID.with(Cell::get), Some(9));
            });
            assert_eq!(CURRENT_REQUEST_ID.with(Cell::get), Some(7));
        });
        assert_eq!(CURRENT_REQUEST_ID.with(Cell::get), None);
    }

    #[test]
    fn formats_line_with_empty_or_numeric_request_id_and_local_tz() {
        let tz = TimeZone::Posix(PosixTz::parse("CST-8").unwrap());
        // 2026-01-01 20:00:00.123 UTC -> 2026-01-02 04:00:00.123 UTC+8
        let ts = UNIX_EPOCH + Duration::from_millis(1_767_297_600_123);
        let info_line = format_line_with_tz(
            &tz,
            ts,
            LogLevel::Info,
            None,
            "main",
            "racal.server",
            42,
            format_args!("server started"),
        );
        assert_eq!(
            info_line,
            "01-02 04:00:00.123  INFO [ main] racal.server:42 - server started\n"
        );

        let debug_line = format_line_with_tz(
            &tz,
            ts,
            LogLevel::Debug,
            Some(12345),
            "tokio-runtime-worker",
            "racal.protocol",
            88,
            format_args!("racal request connection=00000001 code=NC length=2 event=received"),
        );
        assert_eq!(
            debug_line,
            "01-02 04:00:00.123 DEBUG [12345 tokio-runtime-worker] racal.protocol:88 - racal request connection=00000001 code=NC length=2 event=received\n"
        );
    }

    #[test]
    fn posix_tz_handles_dst_transitions() {
        let est = PosixTz::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // 2026-01-15 12:00:00 UTC -> EST (-5h)
        assert_eq!(est.offset_at(1_768_478_400), -5 * 3_600);
        // 2026-07-15 12:00:00 UTC -> EDT (-4h)
        assert_eq!(est.offset_at(1_784_116_800), -4 * 3_600);

        let fixed = PosixTz::parse("<+08>-8").unwrap();
        assert_eq!(fixed.offset_at(1_768_478_400), 8 * 3_600);
    }

    #[test]
    fn parses_synthetic_tzif_v2_file() {
        let mut buf = Vec::new();
        // v1 header: 0 transitions, 1 type, 4 char bytes
        buf.extend_from_slice(b"TZif2");
        buf.extend_from_slice(&[0u8; 15]);
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&4u32.to_be_bytes());
        // v1 data: 1 ttinfo (+08) + "CST\0"
        buf.extend_from_slice(&(8 * 3_600i32).to_be_bytes());
        buf.push(0);
        buf.push(0);
        buf.extend_from_slice(b"CST\0");
        // v2 header: 1 transition at 1000, 2 types
        buf.extend_from_slice(b"TZif2");
        buf.extend_from_slice(&[0u8; 15]);
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&2u32.to_be_bytes());
        buf.extend_from_slice(&4u32.to_be_bytes());
        buf.extend_from_slice(&1_000i64.to_be_bytes());
        buf.push(1);
        buf.extend_from_slice(&(7 * 3_600i32).to_be_bytes());
        buf.push(0);
        buf.push(0);
        buf.extend_from_slice(&(8 * 3_600i32).to_be_bytes());
        buf.push(0);
        buf.push(0);
        buf.extend_from_slice(b"CST\0");
        buf.extend_from_slice(b"\nCST-8\n");

        let tzif = TzifData::parse(&buf).unwrap();
        assert_eq!(tzif.offset_at(500), 7 * 3_600);
        assert_eq!(tzif.offset_at(1_500), 8 * 3_600);
    }

    #[cfg(unix)]
    #[test]
    fn reads_host_localtime_if_present() {
        if let Ok(bytes) = fs::read("/etc/localtime") {
            assert!(TzifData::parse(&bytes).is_some());
        }
    }
}
