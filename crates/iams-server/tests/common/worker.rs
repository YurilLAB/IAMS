// The LLVM exit hook writes a profile and diagnostics after confinement.
// Measure the caller only. The coverage job builds a normal worker from
// the same checkout first. Every other run uses Cargo's test binary.
pub(crate) const IAMS: &str = match (
    option_env!("CARGO_LLVM_COV"),
    option_env!("IAMS_COVERAGE_WORKER"),
) {
    (Some(_), Some(binary)) => binary,
    _ => env!("CARGO_BIN_EXE_iams"),
};
