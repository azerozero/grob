//! Consistent log timestamp formatting.
//!
//! All tracing subscribers use [`UtcTimer`](struct@crate::shared::log_time::UtcTimer) so timestamps are rendered in UTC
//! with an explicit `Z`, regardless of the host timezone or which init path
//! (plain, JSON, or OpenTelemetry) was taken. This removes the cross-run
//! inconsistency that arises when some output is local-time and some is UTC,
//! and it sidesteps the well-known unsoundness of reading the local UTC offset
//! from a multi-threaded process.

use std::fmt;

use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;

/// Renders event timestamps as RFC 3339 UTC with millisecond precision.
///
/// Example output: `2026-05-25T16:14:32.481Z`.
#[derive(Clone, Copy, Debug, Default)]
pub struct UtcTimer;

impl FormatTime for UtcTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> fmt::Result {
        write!(
            w,
            "{}",
            jiff::Timestamp::now().strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
        )
    }
}

/// Formats a timestamp exactly like chrono's `DateTime<Utc>::to_rfc3339`.
///
/// Fractional seconds use 0, 3, 6 or 9 digits and the offset is `+00:00`.
/// The audit-log hash chain is computed over this string, so the format must
/// stay byte-identical to what older releases (built on chrono) produced.
pub fn rfc3339(ts: jiff::Timestamp) -> String {
    let ns = ts.subsec_nanosecond();
    let frac = if ns == 0 {
        ""
    } else if ns % 1_000_000 == 0 {
        "%.3f"
    } else if ns % 1_000 == 0 {
        "%.6f"
    } else {
        "%.9f"
    };
    ts.strftime(&format!("%Y-%m-%dT%H:%M:%S{frac}+00:00"))
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::rfc3339;

    #[test]
    fn rfc3339_matches_chrono_output() {
        // Expected strings are what chrono 0.4 `to_rfc3339()` produced.
        for (input, expected) in [
            ("2026-09-23T00:00:00Z", "2026-09-23T00:00:00+00:00"),
            ("2026-09-23T00:00:00.5Z", "2026-09-23T00:00:00.500+00:00"),
            (
                "2026-09-23T00:00:00.123456Z",
                "2026-09-23T00:00:00.123456+00:00",
            ),
            (
                "2026-09-23T00:00:00.1234Z",
                "2026-09-23T00:00:00.123400+00:00",
            ),
            (
                "2026-09-23T00:00:00.123456789Z",
                "2026-09-23T00:00:00.123456789+00:00",
            ),
            (
                "2026-09-23T00:00:00.000000001Z",
                "2026-09-23T00:00:00.000000001+00:00",
            ),
        ] {
            assert_eq!(rfc3339(input.parse().unwrap()), expected, "{input}");
        }
    }
}
