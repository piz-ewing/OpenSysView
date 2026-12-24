//! 公共时间换算工具，避免各模块重复实现 civil day / FILETIME tick 计算。

use std::time::{SystemTime, UNIX_EPOCH};

/// 1601-01-01 到 1970-01-01 的秒数。
pub const UNIX_EPOCH_SECS: u64 = 11_644_473_600;
pub const UNIX_EPOCH_TICKS: u64 = UNIX_EPOCH_SECS * 10_000_000;

pub fn unix_secs_to_filetime_ticks(secs: u64) -> u64 {
    secs.saturating_add(UNIX_EPOCH_SECS)
        .saturating_mul(10_000_000)
}

pub fn unix_secs_nanos_to_filetime_ticks(secs: u64, nanos: u32) -> u64 {
    unix_secs_to_filetime_ticks(secs).saturating_add(u64::from(nanos) / 100)
}

pub fn system_time_to_filetime_ticks(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| {
            unix_secs_nanos_to_filetime_ticks(duration.as_secs(), duration.subsec_nanos())
        })
        .unwrap_or(0)
}

pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (year + if month <= 2 { 1 } else { 0 }, month, day)
}
