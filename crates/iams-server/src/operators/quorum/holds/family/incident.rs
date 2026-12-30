//! A write-only refusal from the confined evidence Porter. This separate
//! channel has no lookup, acknowledgement of shared revocation, receipt
//! submission or application errand. A broken connection stops releases.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    scope: Digest,
    nonce: [u8; 16],
    /// The initial handshake has no incident.
    block: Option<Digest>,
}

pub(crate) struct Reporter {
    scope: Digest,
    line: Mutex<Option<Wire>>,
}
impl Reporter {
    pub(crate) fn open(socket: UnixStream, view: &Issuance) -> io::Result<Self> {
        let channel = Self {
            scope: scope(view),
            line: Mutex::new(Some(Wire::new(socket)?)),
        };
        channel.write(None)?;
        Ok(channel)
    }
    pub(crate) fn refuse(&self, family: &str) -> io::Result<()> {
        let value: Digest = b64::decode(family)
            .and_then(|v| v.try_into().ok())
            .filter(|v| *v != [0; 32] && b64::encode(v) == family)
            .ok_or_else(invalid)?;
        self.write(Some(value))
    }

    fn write(&self, block: Option<Digest>) -> io::Result<()> {
        let mut slot = self.line.try_lock().map_err(|_| invalid())?;
        let mut line = slot.take().ok_or_else(invalid)?;
        let nonce = *random::bytes::<16>();
        line.start();
        line.send(
            &Report {
                scope: self.scope,
                nonce,
                block,
            },
            512,
        )?;
        if line.receive::<[u8; 16]>(96)? != nonce {
            return Err(invalid());
        }
        *slot = Some(line);
        Ok(())
    }
}

pub(super) fn accept(
    mut line: Wire,
    log: &Holds,
    scope: Digest,
    connected: &AtomicBool,
) -> io::Result<()> {
    let result = receive(&mut line, log, scope, connected);
    connected.store(false, Ordering::Release);
    result
}

fn receive(line: &mut Wire, log: &Holds, scope: Digest, connected: &AtomicBool) -> io::Result<()> {
    let mut ready = false;
    while let Some(report) = line.accept::<Report>(512)? {
        if report.scope != scope || ready != report.block.is_some() {
            return Err(invalid());
        }
        if let Some(family) = report.block {
            deny(log, scope, family)?;
        } else {
            ready = true;
            connected.store(true, Ordering::Release);
        }
        line.send(&report.nonce, 96)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn from_handshake_to_disconnect_only_a_live_reporter_can_allow_checks() {
        let _turn = crate::turns::locks_of_files_count();
        let file = tempfile::NamedTempFile::new().unwrap();
        let open = |head| Holds::open(file.reopen().unwrap(), head);
        let scope = [9; 32];
        let family = [7; 32];
        let log = open([0; 32]).unwrap();
        let connected = AtomicBool::new(false);
        let checkpoint = std::thread::scope(|threads| {
            let (request, channel) = UnixStream::pair().unwrap();
            let gate = Gate {
                scope,
                line: Mutex::new(Some(Wire::new(request).unwrap())),
            };
            let channel = Wire::new(channel).unwrap();
            let queries = threads.spawn(|| check(channel, &log, scope, &connected));
            assert!(gate.query(None).unwrap());
            assert!(!gate.query(Some(family)).unwrap());
            let (sender, receiver) = UnixStream::pair().unwrap();
            let reporter = Reporter {
                scope,
                line: Mutex::new(Some(Wire::new(sender).unwrap())),
            };
            let line = Wire::new(receiver).unwrap();
            let blocks = threads.spawn(|| accept(line, &log, scope, &connected));
            reporter.write(None).unwrap();
            assert!(gate.query(Some(family)).unwrap());
            reporter.refuse(&b64::encode(family)).unwrap();
            let snapshot = checkpoint(&log, &connected).unwrap();
            assert_eq!(snapshot.first, Some(family));
            assert_eq!(snapshot.pending, 1);
            assert!(snapshot.reporter_ready);
            reporter.refuse(&b64::encode(family)).unwrap();
            assert_eq!(snapshot.head, checkpoint(&log, &connected).unwrap().head);
            assert!(!gate.query(Some(family)).unwrap());
            assert!(gate.query(Some([6; 32])).unwrap());
            drop(reporter);
            blocks.join().unwrap().unwrap();
            assert!(!gate.query(Some([6; 32])).unwrap());
            drop(gate);
            queries.join().unwrap().unwrap();
            snapshot
        });
        drop(log);
        assert!(open([0; 32]).is_err());
        let recovered = open(checkpoint.head).unwrap();
        assert!(recovered.refuses(session(scope, family)));
        assert_eq!(recovered.0.lock().incidents.len(), 1);
        assert_eq!(file.as_file().metadata().unwrap().len(), 65);
    }

    #[test]
    fn invalid_incidents_cannot_acknowledge_or_change_a_hold() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let log = Holds::open(file.reopen().unwrap(), [0; 32]).unwrap();
        let scope = [1; 32];
        let send = |line: &mut Wire, scope, block| {
            line.send(
                &Report {
                    scope,
                    nonce: [3; 16],
                    block,
                },
                512,
            )
            .unwrap();
        };
        for case in 0..5 {
            let (local, remote) = UnixStream::pair().unwrap();
            let mut caller = Wire::new(local).unwrap();
            if case != 0 {
                send(&mut caller, scope, None);
            }
            match case {
                0 => send(&mut caller, scope, Some([7; 32])),
                1 => send(&mut caller, [2; 32], Some([7; 32])),
                2 => send(&mut caller, scope, None),
                3 => send(&mut caller, scope, Some([0; 32])),
                _ => caller.send(&Control::Pending, 512).unwrap(),
            }
            let connected = AtomicBool::new(false);
            assert!(accept(Wire::new(remote).unwrap(), &log, scope, &connected).is_err());
            assert!(!connected.load(Ordering::Acquire));
            assert_eq!(checkpoint(&log, &connected).unwrap().head, [0; 32]);
            if case != 0 {
                assert_eq!(caller.receive::<[u8; 16]>(96).unwrap(), [3; 16]);
            }
            assert!(caller.receive::<[u8; 16]>(96).is_err());
        }
    }
}
