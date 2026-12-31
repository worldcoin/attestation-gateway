use std::{collections::HashMap, time::SystemTime};

use crate::{android::cert_chain::CertChain, nonces::TokenDetails, utils::BundleIdentifier};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndroidRiskDecision {
    Allow,
    Reject,
    /// Rejects with a reason the deployment names, such as `example_rule`. The client still
    /// receives only `attestation_rejected`; the reason goes to the server-side reason tag, the
    /// analytics record's error text and the attestation observer. A reason outside
    /// `[a-z0-9_]{1,64}` is recorded as `invalid_reason` instead of being forwarded.
    ///
    /// The reason becomes a metric tag value, so it must come from a fixed set of rule names
    /// in the deployment, never be built per request.
    RejectWithReason(&'static str),
    /// Allows the attestation but names a rule it matched, such as a rule that is only measured
    /// or not yet enforced. The reason tag `risk_evaluator_flagged_<name>` goes to the
    /// `attestation_gateway.android_risk_flagged` metric and the attestation observer; the
    /// client sees nothing. The name follows the same rules as for `RejectWithReason`.
    Flag(&'static str),
}

/// Longest deployment-named reason forwarded as is, so the prefixed tag stays short.
pub const MAX_RISK_REASON_BYTES: usize = 64;

/// The reason as recorded: the deployment's reason when it is a short snake-case name,
/// otherwise `invalid_reason`, so a bad name cannot reach metrics tags or downstream schemas.
#[must_use]
pub fn sanitized_risk_reason(reason: &'static str) -> &'static str {
    let valid = !reason.is_empty()
        && reason.len() <= MAX_RISK_REASON_BYTES
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if valid { reason } else { "invalid_reason" }
}

pub struct AndroidAttestationInput<'a> {
    pub raw_cert_chain: &'a [String],
    pub nonce: &'a str,
    pub requested_exp: Option<i64>,
    pub app_version: &'a str,
    pub bundle_identifier: &'a BundleIdentifier,
    pub device_model: Option<&'a str>,
    pub request_headers: &'a HashMap<String, String>,
    pub token_details: &'a TokenDetails,
}

pub struct AndroidRiskContext<'a> {
    pub raw_cert_chain: &'a [String],
    pub parsed_cert_chain: &'a CertChain,
    pub nonce: &'a str,
    pub requested_exp: Option<i64>,
    pub app_version: &'a str,
    pub bundle_identifier: &'a BundleIdentifier,
    pub device_model: Option<&'a str>,
    pub request_headers: &'a HashMap<String, String>,
    pub token_details: &'a TokenDetails,
    pub evaluated_at: SystemTime,
}

pub trait AndroidRiskEvaluator: Send + Sync {
    #[must_use]
    fn evaluate(&self, context: &AndroidRiskContext<'_>) -> AndroidRiskDecision;
}

#[derive(Debug, Default)]
pub struct AllowAllAndroidRiskEvaluator;

impl AndroidRiskEvaluator for AllowAllAndroidRiskEvaluator {
    fn evaluate(&self, _context: &AndroidRiskContext<'_>) -> AndroidRiskDecision {
        AndroidRiskDecision::Allow
    }
}
