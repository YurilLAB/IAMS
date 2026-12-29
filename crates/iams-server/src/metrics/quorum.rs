//! Redacted Prometheus samples for a supervisor's private monitoring channel.
//! A signed observation, the local relay and a supervised filter are different
//! sources of information. Neither counters nor reachability authorize work.
use super::Page;
use crate::operators::quorum::readiness::Profile;

impl Profile {
    /// Render only a fresh, independently challenged status proof. Exclude
    /// all pins, identities, request IDs and caller-provided strings. A bare
    /// worker proof says nothing about reachability, including a count of zero.
    pub fn metrics(
        &self,
        input: impl std::io::Read,
        nonce: &str,
        clock: &impl iams_core::Clock,
    ) -> Option<String> {
        let report = self.report(input, nonce, clock)?;
        let mut page = Page::default();
        let scope = self.scope();
        let mut gauge = |name: &str, help: &str, value: u64| {
            page.metric(name, "gauge", help);
            page.sample(name, &[("scope", &scope)], value);
        };
        gauge(
            "iams_quorum_active_epoch",
            "Membership epoch verified for this service.",
            report.epoch,
        );
        gauge(
            "iams_quorum_eligible_voters",
            "Enrolled identities in the verified roster.",
            5,
        );
        gauge(
            "iams_quorum_required_approvals",
            "Distinct approvals required per protected operation.",
            3,
        );
        gauge(
            "iams_quorum_observation_expires_seconds",
            "Unix time at which this observation expires.",
            report.until,
        );
        gauge(
            "iams_quorum_voters_surveyed",
            "Whether the observation includes a voter survey.",
            u64::from(report.responding.is_some()),
        );
        if let Some(count) = report.responding {
            gauge(
                "iams_quorum_responding_voters",
                "Distinct signed replies to this challenge.",
                count as u64,
            );
            gauge(
                "iams_quorum_threshold_observed",
                "Whether at least three voters responded. This is not approval.",
                u64::from(count >= 3),
            );
        }
        page.one(
            "iams_keeper_quorum_enforced",
            "gauge",
            "Whether this runtime enforces service-wide keeper approvals.",
            0,
        );
        Some(page.0)
    }
}
