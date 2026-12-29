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
pub(crate) fn observed_release(marker: &'static str) {
    if let Ok(expected) = std::env::var("IAMS_CI_RELEASE_WORKER") {
        assert_eq!(Some(IAMS), option_env!("IAMS_CI_RELEASE_WORKER"));
        assert_eq!(IAMS, expected);
        let bytes = std::fs::read(IAMS).unwrap();
        let hash = iams_crypto::hash::sha256(&bytes);
        assert_eq!(
            iams_crypto::b64::encode(hash),
            std::env::var("IAMS_CI_RELEASE_DIGEST").unwrap()
        );
        iams_core::conformance::observed(marker);
    }
}
