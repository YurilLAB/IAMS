//! Hours at which something is open, by the clock on the wall of whoever has them.

use std::fmt;

use jiff::civil::{Date, time};
use jiff::tz::{TimeZone, TimeZoneDatabase};
use jiff::{Timestamp, ToSpan};
use serde::{Deserialize, Serialize};

const DAYS: [&str; 7] = [
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
];
/// The minutes of a day.
const MIDNIGHT: u16 = 24 * 60;
/// Nobody has more shifts.
const MOST: usize = 20;

/// Such as `Mon-Fri 07:00-19:00`, in one time zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Written", into = "Written")]
pub struct Hours {
    written: Written,
    spans: Vec<Span>,
    zone: TimeZone,
}

/// As people write them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Written {
    hours: Vec<String>,
    time_zone: String,
}

/// From one minute of a day on until another one. If that isn't later, it is one of
/// the next day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    /// From Monday on: whether it begins on that day.
    days: [bool; 7],
    from: u16,
    to: u16,
}

impl Hours {
    /// `hours` such as `Mon-Fri 07:00-19:00`, `Sat,Sun 09:00-12:30` or
    /// `Fri 22:00-06:00`, which ends on Saturday. `time_zone` is a name such as
    /// `Australia/Sydney`.
    pub fn new(hours: &[String], time_zone: &str) -> Result<Self, String> {
        if hours.is_empty() || hours.len() > MOST {
            return Err(format!("between one and {MOST} entries, please"));
        }
        let spans = hours.iter().map(|text| {
            Span::parse(text).ok_or_else(|| {
                format!("{text:?} is not like \"Mon-Fri 07:00-19:00\", from 00:00 to 24:00")
            })
        });
        // Not that of the system: it may be another one on each machine, and the key
        // keeper can't open files.
        let zone = TimeZoneDatabase::bundled().get(time_zone);
        let zone = zone.map_err(|_| {
            format!("there is no time zone {time_zone:?}; they are called \"Australia/Sydney\"")
        })?;
        Ok(Self {
            spans: spans.collect::<Result<_, _>>()?,
            zone,
            written: Written {
                hours: hours.to_vec(),
                time_zone: time_zone.into(),
            },
        })
    }

    /// Whether it is open at that Unix time, and then until when.
    pub fn open_until(&self, at: u64) -> Option<u64> {
        let now = Timestamp::from_second(i64::try_from(at).ok()?).ok()?;
        let today = now.to_zoned_datetime(self.zone.clone()).date();
        // It may have begun yesterday.
        let begun = [Some(today), today.yesterday().ok()].into_iter().flatten();
        let spans = begun.flat_map(|day| self.spans.iter().map(move |span| (day, span)));
        let ends = spans.filter_map(|(day, span)| {
            let weekday = day.weekday().to_monday_zero_offset();
            if !span.days[usize::try_from(weekday).ok()?] {
                return None;
            }
            let from = self.at(day, span.from)?;
            let to = self.at(span.last_day(day)?, span.to)?;
            (from <= at && at < to).then_some(to)
        });
        ends.max()
    }

    /// The Unix time at which the clock shows that. If it shows it twice that night, the
    /// first time; if it skips it, as much later as it has skipped.
    fn at(&self, day: Date, minute: u16) -> Option<u64> {
        let day = if minute == MIDNIGHT {
            day.tomorrow().ok()?
        } else {
            day
        };
        let minute = i8::try_from(minute % MIDNIGHT / 60)
            .ok()
            .zip(i8::try_from(minute % 60).ok());
        let (hour, minute) = minute?;
        let clock = day.to_datetime(time(hour, minute, 0, 0));
        let at = clock.to_zoned_datetime(self.zone.clone()).ok()?.timestamp();
        u64::try_from(at.as_second()).ok()
    }
}

impl Span {
    fn parse(text: &str) -> Option<Self> {
        let (days, hours) = text.trim().split_once(' ')?;
        let (from, to) = hours.trim().split_once('-')?;
        let (from, to) = (minute_of(from)?, minute_of(to)?);
        // All day is 00:00-24:00. The same twice could be that, or nothing.
        if from == to || from == MIDNIGHT || to == 0 {
            return None;
        }
        let mut on = [false; 7];
        for part in days.split(',') {
            let (first, last) = part.split_once('-').unwrap_or((part, part));
            let (first, last) = (day_of(first)?, day_of(last)?);
            // Fri-Mon goes over the end of the week.
            for day in 0..=(last + 7 - first) % 7 {
                on[(first + day) % 7] = true;
            }
        }
        Some(Self { days: on, from, to })
    }

    /// The day on which it ends, if it begins on `day`.
    fn last_day(&self, day: Date) -> Option<Date> {
        if self.to > self.from {
            Some(day)
        } else {
            day.checked_add(1.day()).ok()
        }
    }
}

/// `Mon` or `Monday`.
fn day_of(text: &str) -> Option<usize> {
    let text = text.trim().to_ascii_lowercase();
    DAYS.iter().position(|d| *d == text || d[..3] == text)
}

/// `07:30`
fn minute_of(text: &str) -> Option<u16> {
    let (hour, minute) = text.trim().split_once(':')?;
    let number = |text: &str| {
        let is_number = text.len() == 2 && text.bytes().all(|b| b.is_ascii_digit());
        is_number.then(|| text.parse::<u16>().ok()).flatten()
    };
    let (hour, minute) = (number(hour)?, number(minute)?);
    let at = hour * 60 + minute;
    (minute < 60 && at <= MIDNIGHT).then_some(at)
}

impl fmt::Display for Hours {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Written { hours, time_zone } = &self.written;
        write!(f, "{} ({time_zone})", hours.join(", "))
    }
}

impl TryFrom<Written> for Hours {
    type Error = String;

    fn try_from(w: Written) -> Result<Self, String> {
        Self::new(&w.hours, &w.time_zone)
    }
}

impl From<Hours> for Written {
    fn from(hours: Hours) -> Self {
        hours.written
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hours(text: &[&str], zone: &str) -> Hours {
        let text: Vec<String> = text.iter().map(ToString::to_string).collect();
        Hours::new(&text, zone).unwrap()
    }

    /// Unix time of that moment, with its offset from UTC.
    fn unix(text: &str) -> u64 {
        let at: Timestamp = text.parse().unwrap();
        at.as_second().try_into().unwrap()
    }

    fn until(hours: &Hours, at: &str) -> Option<String> {
        let end = hours.open_until(unix(at))?;
        let end = Timestamp::from_second(end.try_into().unwrap()).unwrap();
        let end = end.to_zoned_datetime(hours.zone.clone());
        Some(end.strftime("%a %d %H:%M").to_string())
    }

    #[test]
    fn it_goes_by_the_clock_on_the_wall() {
        let office = hours(
            &["Mon-Fri 07:00-19:00", "Sat 09:00-12:30"],
            "Australia/Sydney",
        );
        // 28 December 2026 is a Monday. In Sydney, it is eleven hours later than in London.
        for (at, end) in [
            ("2026-12-28T06:59:59+11", None),
            ("2026-12-28T07:00:00+11", Some("Mon 28 19:00")),
            ("2026-12-28T18:59:59+11", Some("Mon 28 19:00")),
            ("2026-12-28T19:00:00+11", None),
            // Still Sunday in London.
            ("2026-12-27T20:00:00Z", Some("Mon 28 19:00")),
            ("2027-01-02T08:59:59+11", None),
            ("2027-01-02T12:29:00+11", Some("Sat 02 12:30")),
            ("2027-01-02T15:00:00+11", None),
            ("2027-01-03T10:00:00+11", None),
            // In winter, the clock is an hour behind.
            ("2027-06-28T07:00:00+10", Some("Mon 28 19:00")),
            ("2027-06-28T07:00:00+11", None),
        ] {
            assert_eq!(until(&office, at).as_deref(), end, "{at}");
        }
        assert_eq!(
            office.to_string(),
            "Mon-Fri 07:00-19:00, Sat 09:00-12:30 (Australia/Sydney)"
        );
    }

    #[test]
    fn a_shift_can_end_on_the_next_day() {
        let night = hours(&["Fri 22:00-06:00"], "Australia/Perth");
        for (at, end) in [
            ("2027-01-01T21:59:59+08", None),
            ("2027-01-01T22:00:00+08", Some("Sat 02 06:00")),
            ("2027-01-02T05:59:59+08", Some("Sat 02 06:00")),
            ("2027-01-02T06:00:00+08", None),
            ("2027-01-02T23:00:00+08", None),
            ("2027-01-01T03:00:00+08", None),
        ] {
            assert_eq!(until(&night, at).as_deref(), end, "{at}");
        }
        // The later end counts, and Friday to Monday goes over the weekend.
        let both = hours(&["Fri-Mon 08:00-24:00", "Sun 20:00-02:00"], "UTC");
        assert_eq!(
            until(&both, "2027-01-03T21:00:00Z").unwrap(),
            "Mon 04 02:00"
        );
        assert_eq!(
            until(&both, "2027-01-04T21:00:00Z").unwrap(),
            "Tue 05 00:00"
        );
        assert_eq!(until(&both, "2027-01-05T12:00:00Z"), None);
    }

    /// On 4 April 2027, clocks in Sydney go back from three to two, and on 3 October
    /// forward from two to three.
    #[test]
    fn nights_have_more_or_fewer_hours_twice_a_year() {
        let night = hours(&["Sat 22:00-06:00"], "Australia/Sydney");
        let length = |from: &str| {
            let from = unix(from);
            assert_eq!(night.open_until(from - 1), None);
            (night.open_until(from).unwrap() - from) / 3600
        };
        assert_eq!(length("2027-04-03T22:00:00+11"), 9);
        assert_eq!(length("2027-10-02T22:00:00+10"), 7);
        // Half past two doesn't come, or comes twice.
        let early = hours(&["Sun 02:30-05:00"], "Australia/Sydney");
        assert_eq!(early.open_until(unix("2027-10-03T03:29:59+11")), None);
        assert!(early.open_until(unix("2027-10-03T03:30:00+11")).is_some());
        assert!(early.open_until(unix("2027-04-04T02:30:00+11")).is_some());
    }

    #[test]
    fn what_makes_no_sense_is_refused() {
        let is_good = |text: &str, zone: &str| Hours::new(&[text.into()], zone).is_ok();
        for good in [
            "Mon 00:00-24:00",
            "mon,WED,Friday 07:00-19:00",
            "  Fri-Mon 07:00-19:00 ",
            "Sun  22:15-00:15",
        ] {
            assert!(is_good(good, "UTC"), "{good}");
        }
        for bad in [
            "",
            "Mon",
            "07:00-19:00",
            "Mon 07:00",
            "Mon 7:00-19:00",
            "Mon 07:00-19:60",
            "Mon 07:00-24:01",
            "Mon 07:00-07:00",
            "Mon 24:00-06:00",
            "Mon 22:00-00:00",
            "Mo 07:00-19:00",
            "Mon- 07:00-19:00",
            "Mon, 07:00-19:00",
            "Mon 07:00-19:00-20:00",
            "Mon +7:00-19:00",
        ] {
            assert!(!is_good(bad, "UTC"), "{bad}");
        }
        for zone in ["", "Sydney", "AEST", "+10:00", "../../etc/passwd"] {
            assert!(!is_good("Mon 07:00-19:00", zone), "{zone}");
        }
        assert!(Hours::new(&[], "UTC").is_err());
        assert!(Hours::new(&vec!["Mon 07:00-19:00".into(); 21], "UTC").is_err());
    }

    #[test]
    fn they_arrive_as_they_were_sent() {
        let sent = hours(&["Mon-Fri 07:00-19:00"], "Australia/Adelaide");
        let text = serde_json::to_string(&sent).unwrap();
        assert_eq!(serde_json::from_str::<Hours>(&text).unwrap(), sent);
        let wrong = text.replace("07:00", "7 am");
        assert!(serde_json::from_str::<Hours>(&wrong).is_err());
    }

    proptest! {
        /// Without a time zone in the way, it is a question of minutes in a week.
        #[test]
        fn it_is_open_when_the_week_says_so(
            at in 1_700_000_000_u64..1_900_000_000,
            day in 0_usize..7, days in 0_usize..7,
            from in 0_u16..1440, to in 1_u16..=1440,
        ) {
            prop_assume!(from != to);
            let clock = |m: u16| format!("{:02}:{:02}", m / 60, m % 60);
            let last = DAYS[(day + days) % 7];
            let text = format!("{}-{last} {}-{}", DAYS[day], clock(from), clock(to));
            let open = Hours::new(&[text], "UTC").unwrap();
            // 1 January 1970 was a Thursday.
            let second = (at + 3 * 86_400) % (7 * 86_400);
            let length = u64::from(if to > from { to - from } else { to + 1440 - from }) * 60;
            let left = (0..=days).filter_map(|n| {
                let start = ((day + n) % 7) as u64 * 86_400 + u64::from(from) * 60;
                let since = (second + 7 * 86_400 - start) % (7 * 86_400);
                (since < length).then(|| length - since)
            });
            prop_assert_eq!(open.open_until(at), left.max().map(|left| at + left));
        }
    }
}
