//! What somebody types in, or pipes from another program.

use std::io::{self, BufRead, IsTerminal};

use zeroize::Zeroizing;

/// One line.
pub fn line(what: &str) -> Result<String, String> {
    eprintln!("{what}:");
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line);
    read.map_err(|e| e.to_string())?;
    Ok(line)
}

/// One line that nobody should see: a terminal doesn't show it.
pub fn secret(what: &str) -> Result<Zeroizing<String>, String> {
    #[cfg(unix)]
    let _hidden = hidden::Hidden::now();
    let mut line = Zeroizing::new(line(what)?);
    let end = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(end);
    Ok(line)
}

/// A new passphrase. Whoever types it can't see it, so they do that twice.
pub fn new_passphrase() -> Result<Zeroizing<String>, String> {
    let first = secret(
        "Choose a passphrase for the key. Nobody can help if you forget it. Type it and press Enter",
    )?;
    if io::stdin().is_terminal() && secret("The same again")? != first {
        return Err("that wasn't the same twice; nothing was made".into());
    }
    Ok(first)
}

#[cfg(unix)]
mod hidden {
    use std::io::{self, IsTerminal};

    use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};

    /// The terminal shows nothing but the end of a line, until this is dropped.
    pub struct Hidden(Termios);

    impl Hidden {
        /// `None` if there is no terminal.
        pub fn now() -> Option<Self> {
            let stdin = io::stdin();
            let before = stdin.is_terminal().then(|| tcgetattr(&stdin).ok())??;
            let mut hidden = before.clone();
            hidden.local_modes.remove(LocalModes::ECHO);
            hidden.local_modes.insert(LocalModes::ECHONL);
            tcsetattr(&stdin, OptionalActions::Now, &hidden).ok()?;
            Some(Self(before))
        }
    }

    impl Drop for Hidden {
        fn drop(&mut self) {
            let _ = tcsetattr(io::stdin(), OptionalActions::Now, &self.0);
        }
    }
}
