//! Where a log ended, to be kept somewhere else.
//!
//! A chain that has lost its last records is still a chain. Whoever takes over a
//! machine can cut off what they did, and with the key they can even write
//! another log. But they can't change what others have been told before: that
//! this log had so many records, and that the last one had this MAC.
//!
//! An [`End`] says nothing about what is in the log, so anybody may have it.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::Record;

/// Where a log ended at some moment. As text:
/// `1f0c22d0a1b2c3d4:10532:3f2a9c0d11e2f3a43f2a9c0d11e2f3a4`, which is the first
/// record, how many there were, and the last one. The 128 bits of that are enough
/// even against somebody who has the key and could try one log after another until one
/// ends the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct End {
    log: u64,
    records: u64,
    last: u128,
}

/// The beginning of a MAC.
fn start(mac: &str) -> u128 {
    let start = mac.get(..32).unwrap_or(mac);
    u128::from_str_radix(start, 16).unwrap_or_default()
}

/// Enough to tell logs apart.
fn name(first_mac: u128) -> u64 {
    (first_mac >> 64) as u64
}

impl End {
    pub(crate) fn new(first_mac: &str, records: u64, last_mac: &str) -> Self {
        Self {
            log: name(start(first_mac)),
            records,
            last: start(last_mac),
        }
    }

    /// How many records there were.
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Which log it is, going by its first record.
    pub fn log(&self) -> String {
        format!("{:016x}", self.log)
    }
}

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { log, records, last } = self;
        write!(f, "{log:016x}:{records}:{last:032x}")
    }
}

/// This isn't the end of an audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "not the end of an audit log, which looks like \
     1f0c22d0a1b2c3d4:10532:3f2a9c0d11e2f3a43f2a9c0d11e2f3a4"
)]
pub struct NotAnEnd;

impl FromStr for End {
    type Err = NotAnEnd;

    fn from_str(text: &str) -> Result<Self, NotAnEnd> {
        let mac = |part: &str, digits| {
            let is_mac = part.len() == digits && part.bytes().all(|b| b.is_ascii_hexdigit());
            let mac = is_mac.then(|| u128::from_str_radix(part, 16).ok());
            mac.flatten().ok_or(NotAnEnd)
        };
        let parts: Vec<_> = text.trim().split(':').collect();
        let [log, records, last] = parts[..] else {
            return Err(NotAnEnd);
        };
        let is_number = records.bytes().all(|b| b.is_ascii_digit());
        let records = records.parse().ok().filter(|n| is_number && *n > 0);
        Ok(Self {
            log: u64::try_from(mac(log, 16)?).map_err(|_| NotAnEnd)?,
            records: records.ok_or(NotAnEnd)?,
            last: mac(last, 32)?,
        })
    }
}

impl TryFrom<String> for End {
    type Error = NotAnEnd;

    fn try_from(text: String) -> Result<Self, NotAnEnd> {
        text.parse()
    }
}

impl From<End> for String {
    fn from(end: End) -> Self {
        end.to_string()
    }
}

/// Whether a log can have ended there once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    /// It has, and may have gone on since.
    Yes,
    /// It has only so many records left.
    CutOff(u64),
    /// Another record is there now.
    Rewritten,
    /// That was another log.
    AnotherLog,
}

/// Enough of a log to tell whether an [`End`] fits: 16 bytes for each record.
#[derive(Debug, Clone, Default)]
pub struct Outline(Vec<u128>);

impl Outline {
    /// Of a log that has been verified.
    pub fn of(log: &[Record]) -> Self {
        Self(log.iter().map(|r| start(&r.mac)).collect())
    }

    /// Where it ends.
    pub fn end(&self) -> Option<End> {
        Some(End {
            log: name(*self.0.first()?),
            records: self.0.len() as u64,
            last: *self.0.last()?,
        })
    }

    /// Whether there is nothing in it.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether this log can have ended there once.
    pub fn fits(&self, end: &End) -> Fit {
        if self.0.first().map(|first| name(*first)) != Some(end.log) {
            return Fit::AnotherLog;
        }
        let nth = usize::try_from(end.records - 1).ok();
        match nth.and_then(|n| self.0.get(n)) {
            Some(last) if *last == end.last => Fit::Yes,
            Some(_) => Fit::Rewritten,
            None => Fit::CutOff(self.0.len() as u64),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_can_be_written_down_and_read() {
        let (first, last) = ("1f0c22d0a1b2c3d4", "00ab00ab00ab00ab00ab00ab00ab00ab");
        let end = End::new(&first.repeat(4), 10_532, &last.repeat(2));
        let text = format!("{first}:10532:{last}");
        assert_eq!((end.to_string(), &*end.log()), (text.clone(), first));
        assert_eq!(text.parse(), Ok(end));
        assert_eq!(format!(" {text}\n").parse(), Ok(end));
        let json = serde_json::to_string(&end).unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(serde_json::from_str::<End>(&json).unwrap(), end);
        for wrong in [
            String::new(),
            format!("{first}:10532"),
            format!("{first}:0:{last}"),
            format!("{first}:+1:{last}"),
            format!("{first}:-1:{last}"),
            format!("{first}:99999999999999999999:{last}"),
            format!("{}:1:{last}", &first[1..]),
            format!("+{}:1:{last}", &first[1..]),
            format!("{first}:1:{}g", &last[1..]),
            format!("{first}:1:{last}:"),
            format!("{first}:1:{first}"),
        ] {
            assert_eq!(wrong.parse::<End>(), Err(NotAnEnd), "{wrong}");
        }
    }
}
