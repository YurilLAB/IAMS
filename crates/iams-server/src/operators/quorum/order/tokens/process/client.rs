//! Fail-stop channels. Status and family revocation on supervision.
//! No credentials or configuration on the issuance submission line.
use super::*;
use std::sync::Mutex;

pub struct Control(Option<Wire>);
impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Control").finish_non_exhaustive()
    }
}
impl Control {
    pub fn start(
        socket: UnixStream,
        plan: &Plan,
        password: &str,
        retry: &Digest,
        holds: &UnixStream,
    ) -> io::Result<Self> {
        if plan.retry != Some(sha256(retry))
            || retry == &[0; 32]
            || plan.database.writer != plan.roles.ordering()
        {
            return Err(invalid());
        }
        let mut line = Wire::new(socket)?;
        line.pass(&[holds.try_clone()?.into()])?;
        line.send(&(plan, password, retry), MAX)?;
        if !line.receive::<bool>(5)? {
            return Err(invalid());
        }
        Ok(Self(Some(line)))
    }

    /// Supervision of a dedicated termination-only worker. The worker
    /// must have an independent copy of the expected recovery pin.
    pub fn recover(socket: UnixStream, plan: &Plan, password: &str) -> io::Result<Self> {
        plan.recovery_pin().ok_or_else(invalid)?;
        let mut line = Wire::new(socket)?;
        line.send(&(plan, password), MAX)?;
        if !line.receive::<bool>(5)? {
            return Err(invalid());
        }
        Ok(Self(Some(line)))
    }

    fn query<T: serde::de::DeserializeOwned + Serialize>(
        &mut self,
        request: Command,
    ) -> io::Result<T> {
        let mut line = self.0.take().ok_or_else(invalid)?;
        line.start();
        line.send(&request, MAX)?;
        let reply = line.receive(MAX)?;
        self.0 = Some(line);
        Ok(reply)
    }

    pub fn status(&mut self) -> io::Result<Status> {
        self.query(Command::Status)
    }
    /// Only an online issuer can prove the independent signing and
    /// ordering keys are live. No token can be obtained with this command.
    pub fn observe(&mut self, nonce: Digest) -> io::Result<Option<Proof>> {
        self.query(Command::Observe(nonce))
    }
    pub fn propose_end(&mut self, family: Digest, id: [u8; 16]) -> io::Result<Option<end::Draft>> {
        self.query(Command::ProposeEnd(family, id))
    }
    pub fn recorded_end(&mut self, family: Digest) -> io::Result<Option<end::Receipt>> {
        self.query(Command::RecordedEnd(family))
    }
    pub fn end_family(
        &mut self,
        r: &end::Request,
        votes: &[Vote],
    ) -> io::Result<Option<end::Receipt>> {
        if votes.len() > 5 {
            return Err(invalid());
        }
        self.query(Command::End(Box::new(r.clone()), votes.to_vec()))
    }
}

pub struct Client(Mutex<Option<Wire>>);
impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}
impl Client {
    pub fn new(socket: UnixStream) -> io::Result<Self> {
        Ok(Self(Mutex::new(Some(Wire::new(socket)?))))
    }
    /// Not after the first error. The orderer has to be started again then.
    pub fn is_open(&self) -> bool {
        self.0.lock().is_ok_and(|line| line.is_some())
    }
    fn exchange<T: serde::de::DeserializeOwned + Serialize>(&self, command: Work) -> io::Result<T> {
        let mut slot = self.0.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        let mut line = slot.take().ok_or_else(invalid)?;
        line.start();
        line.send(&command, MAX)?;
        let reply = line.receive(MAX)?;
        *slot = Some(line);
        Ok(reply)
    }
    pub fn prepare(&self, factors: Attestation) -> io::Result<Option<Evidence>> {
        self.exchange(Work::Prepare(Box::new(factors)))
    }
    pub fn release(
        &self,
        e: &Evidence,
        votes: &[Vote],
        bodies: Option<&Bodies>,
    ) -> io::Result<Option<Authorized>> {
        if votes.len() > 5 {
            return Err(invalid());
        }
        self.exchange(Work::Release(
            Box::new(e.clone()),
            votes.to_vec(),
            bodies.cloned(),
        ))
    }
}
