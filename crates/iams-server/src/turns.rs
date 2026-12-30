//! For tests that would get in each other's way.

use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};

/// A program that is being started has for a moment whatever is open in this process, and with it
/// the locks of files that have been closed here. IAMS starts none where it goes by such locks,
/// but tests do both at once.
static LOCKS_OF_FILES: RwLock<()> = RwLock::new(());

/// Nobody starts a program meanwhile.
pub fn locks_of_files_count() -> RwLockReadGuard<'static, ()> {
    LOCKS_OF_FILES.read_recursive()
}

/// Nobody goes by the locks of files meanwhile.
pub fn programs_start() -> RwLockWriteGuard<'static, ()> {
    LOCKS_OF_FILES.write()
}
