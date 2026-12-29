//! A serial, fail-stop filter for the v1 local errand encoding.
//! The caller and Porter retain their own independent security checks.
use crate::{
    confine,
    errands::{self, HEAD, LONGEST_QUESTION},
    mail::Sent,
    notices::UnusedAccounts,
};
use iams_oidc::alert::Alert;
use serde::{Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;
use zeroize::Zeroizing;

/// Only what the typed local encoder could have emitted. This also rejects
/// ignored, missing defaulted, repeated and differently escaped fields.
pub(crate) fn canonical<T: DeserializeOwned + Serialize>(json: &[u8]) -> bool {
    serde_json::from_slice::<T>(json)
        .ok()
        .and_then(|v| serde_json::to_vec(&v).ok())
        .is_some_and(|v| Zeroizing::new(v).as_slice() == json)
}

fn bounded(bytes: &[u8]) -> bool {
    let (mut depth, mut tokens, mut string, mut escaped, mut length) = (0_i32, 0, false, false, 0);
    for &b in bytes {
        if string {
            length += 1;
            if length > 65536 {
                return false;
            }
            if escaped {
                escaped = false
            } else if b == b'\\' {
                escaped = true
            } else if b == b'"' {
                string = false
            }
        } else {
            match b {
                b'"' => {
                    string = true;
                    length = 0
                }
                b'[' | b'{' => {
                    depth += 1;
                    tokens += 1
                }
                b']' | b'}' => depth -= 1,
                b',' | b':' => tokens += 1,
                _ => {}
            }
            if !(0..=24).contains(&depth) || tokens > 32768 {
                return false;
            }
        }
    }
    depth == 0 && !string
}

fn valid(body: &[u8]) -> bool {
    let Some((&n, rest)) = body.split_first() else {
        return false;
    };
    let Some((name, args)) = rest.split_at_checked(n.into()) else {
        return false;
    };
    let Ok(name) = str::from_utf8(name) else {
        return false;
    };
    schema(name, args)
}

/// The Porter repeats the same structural check before its semantic checks.
pub(crate) fn schema(name: &str, args: &[u8]) -> bool {
    if !bounded(args) {
        return false;
    }
    match name {
        "ready" | "open" | "edition" => args == b"null",
        "show" => args.len() <= 8192 && canonical::<String>(args),
        "near" => canonical::<u32>(args),
        "unused" => canonical::<UnusedAccounts>(args),
        "deliver" => canonical::<Alert>(args),
        "swap_counts" => canonical::<(Vec<Sent>, usize)>(args),
        "drain" => {
            canonical::<u64>(args) && serde_json::from_slice::<u64>(args).is_ok_and(|n| n <= 60000)
        }
        "list_records" | "keep_audit_end" | "audit_ends" | "tell_keepers" | "told_keepers"
        | "show_keeper" | "keepers" => false,
        _ => errands::store_schema(name, args),
    }
}

fn reject() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn header(
    reader: &mut impl Read,
    first: u8,
    expected: u64,
    max: usize,
) -> io::Result<([u8; 12], usize)> {
    let mut h = [0; 12];
    h[0] = first;
    reader.read_exact(&mut h[1..4])?;
    let size = u32::from_le_bytes(h[..4].try_into().map_err(|_| reject())?) as usize;
    if !(HEAD..=max).contains(&size) {
        return Err(reject());
    }
    reader.read_exact(&mut h[4..])?;
    if h[4..] != expected.to_le_bytes() {
        return Err(reject());
    }
    Ok((h, size - HEAD))
}

fn exchange(
    front: &mut (impl Read + Write),
    porter: &mut (impl Read + Write),
    first: u8,
    number: u64,
) -> io::Result<()> {
    let (h, len) = header(front, first, number, LONGEST_QUESTION)?;
    let mut body = Zeroizing::new(vec![0; len]);
    front.read_exact(&mut body)?;
    if !valid(&body) {
        return Err(reject());
    }
    porter.write_all(&h)?;
    porter.write_all(&body)?;
    let mut first = [0];
    porter.read_exact(&mut first)?;
    let (h, len) = header(porter, first[0], number, errands::LONGEST_ANSWER)?;
    front.write_all(&h)?;
    let mut block = Zeroizing::new([0u8; 8192]);
    let mut left = len;
    while left > 0 {
        let size = left.min(block.len());
        porter.read_exact(&mut block[..size])?;
        front.write_all(&block[..size])?;
        left -= size;
    }
    Ok(())
}

/// Both descriptors are connected Unix sockets. No configuration is loaded.
pub fn run() -> io::Result<()> {
    let mut front = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut porter = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    let _ = rustix::thread::set_name(c"iams-scanner");
    let limits = confine::confine(&confine::Needs::of_keeper()).map_err(|_| reject())?;
    if !limits.gaps().is_empty() {
        return Err(reject());
    }
    // Absolute deadline from first byte, even for a slowly trickling peer.
    let (timer, rx) = std::sync::mpsc::sync_channel(0);
    std::thread::Builder::new().spawn(move || {
        while rx.recv().is_ok() {
            if rx.recv_timeout(Duration::from_secs(30)).is_err() {
                std::process::exit(1)
            }
        }
    })?;
    for number in 0..u64::MAX {
        let mut first = [0];
        if front.read(&mut first)? == 0 {
            return Ok(());
        }
        timer.send(()).map_err(|_| reject())?;
        if let Err(e) = exchange(&mut front, &mut porter, first[0], number) {
            // Impossible length triggers the existing Porter alarm, never dispatch.
            let _ = porter.write_all(&[0; 4]);
            return Err(e);
        }
        timer.send(()).map_err(|_| reject())?;
    }
    Err(reject())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn exact_schema() {
        for body in [
            b"\x04pingnull".as_slice(),
            b"\x05readynull",
            b"\x0dpurge_expired[1]",
        ] {
            assert!(valid(body));
        }
        for bad in [
            b"\x04ping[]".as_slice(),
            b"\x04pingnull ",
            b"\x04near-1",
            b"\x04near0.1",
            b"\x05drain60001",
            b"\x07keepersnull",
            b"\x04open{}",
            b"\x05ready",
            b"\xff",
        ] {
            assert!(!valid(bad));
        }
        assert!(!canonical::<std::collections::BTreeMap<String, u8>>(
            br#"{"x":1,"x":2}"#
        ));
        assert!(!bounded(&[b'['; 25]));
    }
    #[test]
    fn no_forward_on_invalid_input() {
        for bytes in [
            vec![255; 4],
            vec![20, 0, 0, 0],
            errands::frame(1, &[b"\x04pingnull"]).unwrap().to_vec(),
            errands::frame(0, &[b"\x04ping[]"]).unwrap().to_vec(),
        ] {
            let mut out = io::Cursor::new(Vec::new());
            assert!(
                exchange(
                    &mut io::Cursor::new(bytes[1..].to_vec()),
                    &mut out,
                    bytes[0],
                    0
                )
                .is_err()
            );
            assert!(out.into_inner().is_empty());
        }
    }
}
