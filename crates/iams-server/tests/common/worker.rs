// Confined children cannot write LLVM profiles. The coverage driver uses
// an uninstrumented worker. Release CI separately tests the exact executable
// from Cargo's verified build report. Local runs default to Cargo's test build.
pub(crate) const IAMS: &str = match (
    option_env!("CARGO_LLVM_COV"),
    option_env!("IAMS_COVERAGE_WORKER"),
    option_env!("IAMS_CI_RELEASE_WORKER"),
) {
    (Some(_), Some(binary), None) => binary,
    (None, None, Some(binary)) => binary,
    _ => env!("CARGO_BIN_EXE_iams"),
};

/// Assert that the built test driver selected the file verified for this
/// run. A stale Cargo build or fallback to the test binary cannot count.
pub(crate) fn observed_worker(release: &'static str, coverage: &'static str) {
    let release_path = std::env::var_os("IAMS_CI_RELEASE_WORKER");
    let coverage_path = std::env::var_os("IAMS_COVERAGE_WORKER");
    let (path, digest, marker) = match (release_path, coverage_path) {
        (Some(path), None) => {
            assert_eq!(Some(IAMS), option_env!("IAMS_CI_RELEASE_WORKER"));
            (path, "IAMS_CI_RELEASE_DIGEST", release)
        }
        (None, Some(path)) => {
            assert!(option_env!("CARGO_LLVM_COV").is_some());
            assert_eq!(Some(IAMS), option_env!("IAMS_COVERAGE_WORKER"));
            (path, "IAMS_COVERAGE_DIGEST", coverage)
        }
        (None, None) => return,
        (Some(_), Some(_)) => panic!("ambiguous process worker selection"),
    };
    assert_eq!(std::ffi::OsStr::new(IAMS), path);
    let bytes = std::fs::read(IAMS).unwrap();
    let hash = iams_crypto::hash::sha256(&bytes);
    assert_eq!(
        iams_crypto::b64::encode(hash),
        std::env::var(digest).unwrap()
    );
    iams_core::conformance::observed(marker);
}
