//! How work that blocks its thread leaves the async runtime's workers.

/// Runs work that blocks its thread, such as store work that waits for the disk or a key
/// derivation, so that it holds up no other task of the async runtime. `block_in_place` needs the
/// multi-threaded runtime, which musigd runs; on a current-thread runtime, as in most tests, the
/// work runs as it is. It nests. The one place to change for a blocking pool.
pub(crate) fn blocking<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}
