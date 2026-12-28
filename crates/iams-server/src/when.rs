//! Times people read: in alert e-mails and on the page they link to.

use jiff::Timestamp;
use jiff::tz::TimeZone;

/// Look up an IANA time zone such as `Australia/Sydney`.
pub fn time_zone(name: &str) -> Option<TimeZone> {
    TimeZone::get(name).ok()
}

/// "25 December 2026 at 2:12 pm AEDT"
pub fn describe(unix: u64, zone: &TimeZone) -> String {
    i64::try_from(unix)
        .ok()
        .and_then(|s| Timestamp::from_second(s).ok())
        .map(|t| {
            t.to_zoned_datetime(zone.clone())
                .strftime("%-d %B %Y at %-I:%M %P %Z")
                .to_string()
        })
        .unwrap_or_else(|| "an unknown time".into())
}

/// "20261225", for the name of a file.
pub fn day(unix: u64) -> String {
    let at = i64::try_from(unix).ok();
    let at = at.and_then(|s| Timestamp::from_second(s).ok());
    at.map_or_else(|| "unknown".into(), |t| t.strftime("%Y%m%d").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_times() {
        let at = |t, z: &str| describe(t, &time_zone(z).unwrap());
        assert_eq!(at(1_800_000_000, "UTC"), "15 January 2027 at 8:00 am UTC");
        assert_eq!(
            at(1_800_000_000, "Australia/Sydney"),
            "15 January 2027 at 7:00 pm AEDT"
        );
        assert_eq!(
            at(1_800_000_000, "Australia/Perth"),
            "15 January 2027 at 4:00 pm AWST"
        );
        assert!(time_zone("Australia/Woop-Woop").is_none());
        describe(u64::MAX, &TimeZone::UTC);
        assert_eq!(day(1_800_000_000), "20270115");
        assert_eq!(day(u64::MAX), "unknown");
    }
}
