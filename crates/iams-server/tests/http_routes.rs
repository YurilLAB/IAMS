//! Verify method sets with optional and separate listeners enabled and disabled.
#![allow(clippy::unwrap_used)]
mod common;
#[path = "common/methods.rs"]
mod methods;

fn administration(module: &str) -> bool {
    matches!(module, "routes/admin" | "routes/approvals")
}

#[tokio::test]
async fn the_mounted_methods_match_the_reviewed_operation_index() {
    let shared = common::setup_with(|mut state| {
        state.sources = vec![common::source("hr", "disposable")];
        state.bait = true;
        state
    })
    .await;
    methods::check(&shared.app, |module, _| {
        matches!(module, "app" | "routes/account" | "routes/scim") || administration(module)
    })
    .await;

    let separate = common::setup_with(|mut state| {
        state.separate_admin = true;
        state
    })
    .await;
    methods::check(&separate.app, |module, path| {
        matches!(module, "app" | "routes/account") && !path.starts_with("/.env")
    })
    .await;
    methods::check(&separate.admin_app, |module, _| administration(module)).await;
    iams_core::conformance::observed("http-methods");
}
