//! Decoys: secrets and accounts that nobody has a reason to use.
//!
//! Whoever breaks in somewhere collects what looks like a password or a key and
//! tries it, and tools driven by AI do so without a second thought. So one that
//! was only ever left lying around tells on them, at a time when they have done
//! nothing else yet.
//!
//! Nothing marks a decoy, in the store or elsewhere. Only the authority's key
//! tells them apart:
//!
//! ```text
//! secret    tag = HMAC(key, contents)[..16]
//!           payload = tag ‖ (contents ⊕ HMAC(mask key, tag)[..16])
//! account   ID = 8 random bytes ‖ HMAC(key, those)[..8], as a version 4 UUID
//! client    ID = HMAC(key, "")[..16], as in any that was made through the API
//! ```
//!
//! The contents say where the secret was left, so that nothing has to be kept
//! about it.

use std::net::Ipv6Addr;

use iams_core::UserId;
use iams_crypto::hash::{ct_eq, derive_key, hmac_sha256};
use iams_crypto::issued::{Kind, carried};
use iams_crypto::{Shielded, b64};

/// Longest name for the place where a decoy is left.
pub const LONGEST_PLACE: usize = 16;

/// Where a decoy was left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// As its owner has named it.
    Named(String),
    /// It was handed out to this address.
    Given(Ipv6Addr),
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Named(name) => f.write_str(name),
            Self::Given(ip) => write!(f, "handed out to {}", ip.to_canonical()),
        }
    }
}

impl Place {
    /// A name for a place: up to [`LONGEST_PLACE`] letters, digits and signs.
    pub fn named(name: &str) -> Option<Self> {
        let ok = !name.is_empty()
            && name.len() <= LONGEST_PLACE
            && name.bytes().all(|b| b.is_ascii_graphic());
        ok.then(|| Self::Named(name.into()))
    }

    fn contents(&self) -> (&'static str, [u8; 16]) {
        match self {
            Self::Named(name) => {
                let mut contents = [0; 16];
                contents[..name.len()].copy_from_slice(name.as_bytes());
                ("named", contents)
            }
            Self::Given(ip) => ("given", ip.octets()),
        }
    }

    fn read(kind: &str, contents: [u8; 16]) -> Option<Self> {
        if kind == "given" {
            return Some(Self::Given(contents.into()));
        }
        let name = contents.split(|b| *b == 0).next()?;
        Self::named(std::str::from_utf8(name).ok()?)
    }
}

/// Makes decoys and recognises them.
#[derive(Debug)]
pub struct Decoys {
    seed: Shielded,
}

fn half(mac: [u8; 32]) -> [u8; 16] {
    mac[..16].try_into().expect("half of it")
}

fn xor(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
    (u128::from_ne_bytes(a) ^ u128::from_ne_bytes(b)).to_ne_bytes()
}

impl Decoys {
    /// The same seed always recognises the same decoys.
    pub fn new(seed: impl Into<Shielded>) -> Self {
        Self { seed: seed.into() }
    }

    fn mac(&self, purpose: &str, data: &[u8]) -> [u8; 32] {
        let key = self.seed.with(|seed| derive_key(seed, purpose));
        hmac_sha256(&*key, data)
    }

    /// A secret that looks like any other. The same place gets the same one.
    pub fn secret(&self, kind: Kind, place: &Place) -> String {
        let (purpose, contents) = place.contents();
        let tag = half(self.mac(purpose, &contents));
        let mask = half(self.mac("mask", &tag));
        let mut payload = [0; 32];
        payload[..16].copy_from_slice(&tag);
        payload[16..].copy_from_slice(&xor(contents, mask));
        kind.carrying(&payload)
    }

    /// Where this was left, if it is one.
    pub fn place_of(&self, secret: &str) -> Option<Place> {
        let (_, payload) = carried(secret)?;
        let (tag, masked) = payload.split_at(16);
        let mask = half(self.mac("mask", tag));
        let contents = xor(masked.try_into().ok()?, mask);
        ["named", "given"].into_iter().find_map(|purpose| {
            let right = ct_eq(&half(self.mac(purpose, &contents)), tag);
            right.then(|| Place::read(purpose, contents)).flatten()
        })
    }

    /// The second half of an account's ID that is a decoy.
    fn mark(&self, start: &[u8]) -> [u8; 8] {
        let mut mark = [0; 8];
        mark.copy_from_slice(&self.mac("account", start)[..8]);
        // As in every random UUID.
        mark[0] = mark[0] & 0x3F | 0x80;
        mark
    }

    /// An ID for an account that nobody is going to use.
    pub fn account(&self) -> UserId {
        let mut id = *UserId::generate().as_bytes();
        let mark = self.mark(&id[..8]);
        id[8..].copy_from_slice(&mark);
        UserId::from_slice(&id).expect("16 bytes")
    }

    /// The name of an application that doesn't exist, to go with a secret. Always
    /// the same one here, and another one everywhere else: whoever has read this
    /// can't know it.
    pub fn client_id(&self) -> String {
        format!("c_{}", b64::encode(half(self.mac("client", b""))))
    }

    /// Whether this account is one of those.
    pub fn is_account(&self, id: UserId) -> bool {
        let (start, end) = id.as_bytes().split_at(8);
        ct_eq(&self.mark(start), end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoys(seed: u8) -> Decoys {
        Decoys::new([seed; 32])
    }

    #[test]
    fn only_the_right_key_recognises_a_secret() {
        let ours = decoys(1);
        for place in [
            Place::named("wiki").unwrap(),
            Place::named("backup-server-07").unwrap(),
            Place::Given("::ffff:203.0.113.9".parse().unwrap()),
            Place::Given("2001:db8::1".parse().unwrap()),
        ] {
            for kind in Kind::ALL {
                let secret = ours.secret(kind, &place);
                assert_eq!(ours.place_of(&secret), Some(place.clone()));
                assert_eq!(decoys(2).place_of(&secret), None);
                // Not even two for the same place look alike to anybody else.
                assert_ne!(secret[8..], decoys(2).secret(kind, &place)[8..]);
            }
        }
        for kind in Kind::ALL {
            assert_eq!(ours.place_of(&kind.generate()), None);
        }
        assert_eq!(ours.place_of("wiki"), None);
        assert_eq!(ours.place_of(""), None);
    }

    #[test]
    fn similar_places_have_nothing_in_common() {
        let ours = decoys(1);
        let secret = |name| ours.secret(Kind::ClientSecret, &Place::named(name).unwrap());
        let (a, b) = (secret("wiki-1"), secret("wiki-2"));
        let same = a.bytes().zip(b.bytes()).skip(8).filter(|(a, b)| a == b);
        assert!(same.count() < 10, "{a} {b}");
    }

    #[test]
    fn places_have_short_names() {
        for bad in ["", "seventeen-letters", "with space", "wiki\n", "k\u{f6}ln"] {
            assert_eq!(Place::named(bad), None, "{bad:?}");
        }
        let given = Place::Given("::ffff:203.0.113.9".parse().unwrap());
        assert_eq!(given.to_string(), "handed out to 203.0.113.9");
    }

    #[test]
    fn every_installation_has_another_client() {
        let id = decoys(1).client_id();
        assert_eq!(id, decoys(1).client_id());
        assert_ne!(id, decoys(2).client_id());
        assert_eq!((id.len(), &id[..2]), (24, "c_"));
    }

    #[test]
    fn accounts_look_like_any_other() {
        let ours = decoys(1);
        for _ in 0..200 {
            let (decoy, ordinary) = (ours.account(), UserId::generate());
            assert_eq!(decoy.0.get_version_num(), 4);
            assert_eq!(decoy.0.get_variant(), ordinary.0.get_variant());
            assert!(ours.is_account(decoy));
            assert!(!ours.is_account(ordinary));
            assert!(!decoys(2).is_account(decoy));
        }
    }
}
