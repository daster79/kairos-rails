//! Public creator-policy readiness, without assigning exchange rates or access.
//!
//! A configured quote engine is distinct from measured eligibility and from
//! permission to execute or charge a job. This projection never changes a ledger.
use crate::{peer_governance::Digest, peer_service_time::VerifiedServicePolicy, peer_turns::Scope};
use anyhow::{ensure, Result};
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CharisConfiguration {
    pub allowance: u64,
    pub contribution_evidence: bool,
    pub once_per_intact_local_ledger: bool,
    pub issuer_approval_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eligibility_policy: Option<Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExpiryConfiguration {
    pub window_days: u8,
    pub alignment: &'static str,
    pub reset_balance_and_fraction: bool,
    pub reset_contribution_history: bool,
    pub renew_charis: bool,
}

/// Explicit values for a console or CLI. The native job lifecycle must establish
/// its own admission, consent, hold, metering and cleanup before any execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Readiness {
    pub status: &'static str,
    pub charis: Option<CharisConfiguration>,
    pub expiry: Option<ExpiryConfiguration>,
    pub earning_rates_id: Option<Digest>,
    pub earning_quote_ready: bool,
    pub service_policy_status: &'static str,
    pub service_policy_id: Option<Digest>,
    pub service_quote_ready: bool,
    pub automatic_earning: bool,
    pub execution_permission: bool,
    pub global_consensus: bool,
    pub unique_person_proof: bool,
}

impl Readiness {
    /// Scope and installed policy come from the retained account, never a policy
    /// supplied by the caller of a quote. An unmatched verified wrapper refuses.
    pub fn inspect(
        scope: Option<&Scope>,
        installed_service: Option<&VerifiedServicePolicy>,
    ) -> Result<Self> {
        let Some(scope) = scope else {
            ensure!(
                installed_service.is_none(),
                "A service policy requires an explicitly configured account"
            );
            return Ok(Self {
                status: "unconfigured",
                charis: None,
                expiry: None,
                earning_rates_id: None,
                earning_quote_ready: false,
                service_policy_status: "unconfigured",
                service_policy_id: None,
                service_quote_ready: false,
                automatic_earning: false,
                execution_permission: false,
                global_consensus: false,
                unique_person_proof: false,
            });
        };
        scope.validate()?;
        let earning_rates_id = scope
            .policy
            .earning
            .as_ref()
            .map(crate::peer_chronos::Rates::id)
            .transpose()?;
        let (service_policy_status, service_policy_id, service_quote_ready) =
            match (&scope.policy.service, installed_service) {
                (None, None) => ("unconfigured", None, false),
                (Some(pin), None) => ("pinned_not_installed", Some(pin.policy_id.clone()), false),
                (Some(pin), Some(policy)) => {
                    ensure!(
                        policy.id() == &pin.policy_id
                            && policy.claims().room == scope.room
                            && policy.claims().issuer == scope.issuer,
                        "Installed service policy differs from the retained account pins"
                    );
                    ("configured", Some(pin.policy_id.clone()), true)
                }
                (None, Some(_)) => {
                    anyhow::bail!("An installed service policy requires an explicit account pin")
                }
            };
        Ok(Self {
            status: if earning_rates_id.is_some() {
                "resource_time_issuer_accounting"
            } else {
                "manual_issuer_accounting"
            },
            charis: Some(CharisConfiguration {
                allowance: scope.policy.charis_allowance,
                contribution_evidence: false,
                once_per_intact_local_ledger: true,
                issuer_approval_required: scope.policy.charis_approval.is_some(),
                eligibility_policy: scope
                    .policy
                    .charis_approval
                    .as_ref()
                    .map(|approval| approval.eligibility_policy.clone()),
            }),
            expiry: Some(ExpiryConfiguration {
                window_days: scope.policy.window_days,
                alignment: "fixed_utc_windows",
                reset_balance_and_fraction: true,
                reset_contribution_history: false,
                renew_charis: false,
            }),
            earning_quote_ready: earning_rates_id.is_some(),
            earning_rates_id,
            service_policy_status,
            service_policy_id,
            service_quote_ready,
            // No rate setting establishes useful-work acceptance, complete
            // process metering, global eligibility or live job authorization.
            automatic_earning: false,
            execution_permission: false,
            global_consensus: false,
            unique_person_proof: false,
        })
    }

    pub fn require_earning_quote(&self) -> Result<()> {
        ensure!(
            self.earning_quote_ready,
            "Creator resource-time earning rates are unconfigured"
        );
        Ok(())
    }

    pub fn require_service_quote(&self) -> Result<()> {
        ensure!(
            self.service_quote_ready,
            "Creator service rates and fair-use policy are not installed"
        );
        Ok(())
    }
}
