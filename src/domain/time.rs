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

fn unix_epoch_date() -> jiff::civil::Date {
    jiff::civil::Date::new(1970, 1, 1).expect("Unix epoch date is valid")
}

pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let (Ok(year), Ok(month), Ok(day)) = (
        i16::try_from(year),
        i8::try_from(month),
        i8::try_from(day),
    ) else {
        return 0;
    };
    let Ok(date) = jiff::civil::Date::new(year, month, day) else {
        return 0;
    };
    unix_epoch_date()
        .until(date)
        .map(|span| i64::from(span.get_days()))
        .unwrap_or(0)
}

pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let Ok(days) = jiff::Span::new().try_days(days) else {
        return (1970, 1, 1);
    };
    let Ok(date) = unix_epoch_date().checked_add(days) else {
        return (1970, 1, 1);
    };
    (
        i64::from(date.year()),
        i64::from(date.month()),
        i64::from(date.day()),
    )
}
