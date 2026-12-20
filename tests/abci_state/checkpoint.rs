//! Attach the test-only ABCI session to the shared checkpoint implementation.
include!("../../src/consensus/machine/checkpoint.rs");

#[cfg(target_os = "linux")]
impl Store<'_> {
    pub(crate) fn duplicate_writer_for_test(&self) -> io::Result<File> {
        self._lock.duplicate_for_test()
    }
}

#[path = "session.rs"]
pub mod session;
