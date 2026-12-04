//! Display saved Unix timestamps in the current system time zone.

const NANOS_PER_SECOND: i128 = 1_000_000_000;

pub(crate) fn relative_ns(origin: Option<i128>, seconds: f64) -> Option<i128> {
    let offset = (seconds * NANOS_PER_SECOND as f64).round();
    if !offset.is_finite() || offset < i128::MIN as f64 || offset >= i128::MAX as f64 {
        return None;
    }
    origin?.checked_add(offset as i128)
}

fn local_parts(seconds: i128) -> Option<libc::tm> {
    let seconds: libc::time_t = seconds.try_into().ok()?;
    let mut parts = std::mem::MaybeUninit::<libc::tm>::uninit();
    // The platform writes to this caller-owned struct only on success.
    #[cfg(unix)]
    let converted = unsafe { !libc::localtime_r(&seconds, parts.as_mut_ptr()).is_null() };
    #[cfg(windows)]
    let converted = unsafe { libc::localtime_s(parts.as_mut_ptr(), &seconds) == 0 };
    converted.then(|| unsafe { parts.assume_init() })
}

pub(crate) fn format_local(
    timestamp_ns: Option<i128>,
    decimals: u8,
    show_date: bool,
) -> Option<String> {
    use std::fmt::Write;

    let timestamp_ns = timestamp_ns?;
    let parts = local_parts(timestamp_ns.div_euclid(NANOS_PER_SECOND))?;
    let mut text = if show_date {
        format!(
            "{:04}-{:02}-{:02} ",
            i64::from(parts.tm_year) + 1900,
            parts.tm_mon + 1,
            parts.tm_mday,
        )
    } else {
        String::new()
    };
    let _ = write!(
        text,
        "{:02}:{:02}:{:02}",
        parts.tm_hour, parts.tm_min, parts.tm_sec
    );
    if decimals > 0 {
        let decimals = decimals.min(9) as usize;
        let fraction = timestamp_ns.rem_euclid(NANOS_PER_SECOND) / 10_i128.pow(9 - decimals as u32);
        let _ = write!(text, ".{fraction:0decimals$}");
    }
    Some(text)
}

pub(crate) fn spans_dates(start: Option<i128>, end: Option<i128>) -> bool {
    let date = |time: Option<i128>| {
        let t = local_parts(time?.div_euclid(NANOS_PER_SECOND))?;
        Some((t.tm_year, t.tm_mon, t.tm_mday))
    };
    date(start) != date(end)
}

pub(crate) fn range_labels(
    origin: Option<i128>,
    (start, end): (f64, f64),
    decimals: u8,
    show_date: bool,
) -> Option<(String, String)> {
    let (start, end) = (relative_ns(origin, start), relative_ns(origin, end));
    let cross_date = spans_dates(start, end);
    Some((
        format_local(start, decimals, show_date || cross_date)?,
        format_local(end, decimals, cross_date)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_saved_integer_fraction_including_pre_epoch_timestamps() {
        #[cfg(unix)]
        {
            let early = format_local(Some(-1), 9, true).unwrap();
            assert!(early.ends_with(".999999999"));
        }
        let late = format_local(Some(1_699_488_567_123_456_789), 6, true).unwrap();
        assert!(late.starts_with("2023-11-"));
        assert!(late.ends_with(":27.123456"));
        assert_eq!(format_local(None, 6, true), None);
        assert_eq!(format_local(Some(i128::MAX), 6, true), None);
        assert_eq!(
            relative_ns(Some(10_000_000_000), -0.25),
            Some(9_750_000_000)
        );
        assert_eq!(relative_ns(None, 1.0), None);
    }
}
