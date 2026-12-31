use std::{sync::Arc, time::SystemTime};

use crate::{
    android::{
        analytics_service::{
            AnalyticsService, AnalyticsServiceNewError, AndroidAttestationAnalyticsEvent,
        },
        cert_chain::CertChain,
        cert_chain_builder::{
            CertChainBuilder, CertChainBuilderBuildChainError, CertChainBuilderNewError,
        },
        key_description::{AttestationApplicationId, SecurityLevel, VerifiedBootState},
        rate_limit_service::{RateLimitService, RateLimitServiceTryIncrError},
        revocation_list::{RevocationList, RevocationListError},
        risk_evaluator::{
            AndroidAttestationInput, AndroidRiskContext, AndroidRiskDecision, AndroidRiskEvaluator,
            sanitized_risk_reason,
        },
    },
    utils::{BundleIdentifier, ErrorCode},
};
use base64::{DecodeError, Engine, engine::general_purpose::STANDARD as Base64};
use redis::aio::ConnectionManager;
use thiserror::Error;

/// Android `KM_ORIGIN_GENERATED`: key generated inside secure `KeyMint` / Keymaster (TEE / `StrongBox`), not imported.
const KM_ORIGIN_GENERATED: u64 = 0;

#[derive(Debug, Error)]
pub enum AndroidAttestationError {
    #[error("rate limit service try incr error: {0}")]
    InternalRateLimitServiceTryIncr(#[source] RateLimitServiceTryIncrError),

    #[error("cert chain builder new error: {0}")]
    CertChainBuilderNew(#[source] CertChainBuilderNewError),

    #[error("analytics service new error: {0}")]
    AnalyticsServiceNew(#[source] AnalyticsServiceNewError),

    #[error("revocation list: {0}")]
    RevocationList(#[source] RevocationListError),

    #[error("rate limit exceeded")]
    RateLimitExceeded,

    #[error("risk evaluator rejected attestation")]
    RiskRejected,

    #[error("risk evaluator rejected attestation: {0}")]
    RiskRejectedWithReason(&'static str),

    #[error("invalid challenge")]
    InvalidChallenge,

    #[error("low security level")]
    LowSecurityLevel,

    #[error("inconsistent security levels")]
    InconsistentSecurityLevels,

    #[error("StrongBox security level does not match certificate chain")]
    StrongBoxChainMismatch,

    #[error("device not locked")]
    DeviceNotLocked,

    #[error("boot not verified")]
    BootNotVerified,

    #[error("key not generated in secure hardware")]
    KeyNotGeneratedInSecureHardware,

    #[error("missing root of trust")]
    MissingRootOfTrust,

    #[error("missing key origin")]
    MissingKeyOrigin,

    #[error("unknown attestation package")]
    UnknownAttestationPackage,

    #[error("invalid attestation signature digest")]
    InvalidAttestationSignatureDigest,

    #[error("invalid package name")]
    InvalidPackageName,

    #[error("certificate revoked")]
    CertificateRevoked,

    #[error("missing certificate digest")]
    MissingCertificateDigest,

    #[error("bad certificate digest encoding: {0}")]
    BadCertificateDigestEncoding(#[source] DecodeError),

    #[error("build chain error: {0}")]
    CertChainBuilderBuildChain(#[source] CertChainBuilderBuildChainError),
}

pub struct AndroidAttestationOutput {
    pub device_public_key: Vec<u8>,
    pub os_patch_level_delta: Option<u32>,
    /// The sanitized name of the rule the risk evaluator flagged, if it allowed with a flag.
    pub risk_flag: Option<&'static str>,
}

#[derive(Clone)]
pub struct AndroidAttestationService {
    cert_chain_builder: CertChainBuilder,
    revocation_list: RevocationList,
    rate_limit_service: RateLimitService,
    analytics_service: AnalyticsService,
    risk_evaluator: Arc<dyn AndroidRiskEvaluator>,
}

impl AndroidAttestationService {
    #[must_use]
    pub fn new(
        cert_chain_builder: CertChainBuilder,
        revocation_list: RevocationList,
        rate_limit_service: RateLimitService,
        analytics_service: AnalyticsService,
        risk_evaluator: Arc<dyn AndroidRiskEvaluator>,
    ) -> Self {
        Self {
            cert_chain_builder,
            revocation_list,
            rate_limit_service,
            analytics_service,
            risk_evaluator,
        }
    }

    /// Loads bundled Android attestation root CAs and fetches the default Google revocation feed.
    pub async fn from_defaults(
        redis: ConnectionManager,
        limit_per_day: Option<isize>,
        analytics_kinesis_stream_arn: String,
        risk_evaluator: Arc<dyn AndroidRiskEvaluator>,
    ) -> Result<Self, AndroidAttestationError> {
        let cert_chain_builder = CertChainBuilder::new_from_default_pem()
            .map_err(AndroidAttestationError::CertChainBuilderNew)?;

        let revocation_list = RevocationList::connect_google_default()
            .await
            .map_err(AndroidAttestationError::RevocationList)?;

        let rate_limit_service = RateLimitService::new(redis, limit_per_day);
        let analytics_service = AnalyticsService::new(analytics_kinesis_stream_arn)
            .await
            .map_err(AndroidAttestationError::AnalyticsServiceNew)?;

        Ok(Self::new(
            cert_chain_builder,
            revocation_list,
            rate_limit_service,
            analytics_service,
            risk_evaluator,
        ))
    }

    /// Background refresh for the revocation list; see [`AndroidRevocationList::spawn_refresh_loop`].
    #[must_use]
    pub fn spawn_refresh_loop(&self) -> tokio::task::JoinHandle<()> {
        self.revocation_list.spawn_refresh_loop()
    }

    pub async fn verify(
        &mut self,
        input: AndroidAttestationInput<'_>,
    ) -> Result<AndroidAttestationOutput, AndroidAttestationError> {
        let build_result = self
            .cert_chain_builder
            .build_chain_from_base64(input.raw_cert_chain);

        let (cert_chain, verify_result) = match build_result {
            Err(e) => (
                None,
                Err(AndroidAttestationError::CertChainBuilderBuildChain(e)),
            ),
            Ok(chain) => {
                let verify_result = match self.verify_chain(
                    &chain,
                    input.nonce,
                    input.app_version,
                    input.bundle_identifier,
                ) {
                    Ok(output) => {
                        let risk_context = AndroidRiskContext {
                            raw_cert_chain: input.raw_cert_chain,
                            parsed_cert_chain: &chain,
                            nonce: input.nonce,
                            requested_exp: input.requested_exp,
                            app_version: input.app_version,
                            bundle_identifier: input.bundle_identifier,
                            device_model: input.device_model,
                            request_headers: input.request_headers,
                            token_details: input.token_details,
                            evaluated_at: SystemTime::now(),
                        };

                        match risk_verdict(self.risk_evaluator.evaluate(&risk_context)) {
                            Err(rejection) => Err(rejection),
                            Ok(risk_flag) => match self
                                .rate_limit_service
                                .try_incr(&input.token_details.aud, &chain)
                                .await
                            {
                                Ok(true) => Ok(AndroidAttestationOutput {
                                    risk_flag,
                                    ..output
                                }),
                                Ok(false) => Err(AndroidAttestationError::RateLimitExceeded),
                                Err(error) => Err(
                                    AndroidAttestationError::InternalRateLimitServiceTryIncr(error),
                                ),
                            },
                        }
                    }
                    Err(error) => Err(error),
                };
                (Some(chain), verify_result)
            }
        };

        self.analytics_service
            .spawn_record(AndroidAttestationAnalyticsEvent {
                base64_cert_chain: input.raw_cert_chain.to_vec(),
                aud: input.token_details.aud.clone(),
                nonce: input.nonce.to_string(),
                app_version: input.app_version.to_string(),
                bundle_identifier: input.bundle_identifier.clone(),
                cert_chain,
                error: verify_result.as_ref().err().map(ToString::to_string),
                request_headers: input.request_headers.clone(),
                device_model: input.device_model.map(str::to_string),
                timestamp: SystemTime::now(),
            });

        verify_result
    }

    fn verify_chain(
        &self,
        cert_chain: &CertChain,
        nonce: &str,
        app_version: &str,
        bundle_identifier: &BundleIdentifier,
    ) -> Result<AndroidAttestationOutput, AndroidAttestationError> {
        if cert_chain.any_serial_revoked(&self.revocation_list) {
            return Err(AndroidAttestationError::CertificateRevoked);
        }

        if cert_chain.session_cert().attestation_challenge()
            != format!("n={nonce},av={app_version}")
        {
            return Err(AndroidAttestationError::InvalidChallenge);
        }

        if !matches!(
            cert_chain.session_cert().attestation_security_level(),
            SecurityLevel::TrustedEnvironment | SecurityLevel::StrongBox
        ) {
            return Err(AndroidAttestationError::LowSecurityLevel);
        }

        if cert_chain.session_cert().key_mint_security_level()
            != cert_chain.session_cert().attestation_security_level()
        {
            return Err(AndroidAttestationError::InconsistentSecurityLevels);
        }

        if !security_level_matches_chain(
            &cert_chain.session_cert().attestation_security_level(),
            cert_chain.has_strong_box_chain_shape(),
        ) {
            return Err(AndroidAttestationError::StrongBoxChainMismatch);
        }

        let verified_boot_state = cert_chain
            .session_cert()
            .verified_boot_state()
            .ok_or(AndroidAttestationError::MissingRootOfTrust)?;

        if verified_boot_state != VerifiedBootState::Verified {
            return Err(AndroidAttestationError::BootNotVerified);
        }

        let device_locked = cert_chain
            .session_cert()
            .device_locked()
            .ok_or(AndroidAttestationError::MissingRootOfTrust)?;

        if !device_locked {
            return Err(AndroidAttestationError::DeviceNotLocked);
        }

        let key_origin = cert_chain
            .session_cert()
            .key_origin()
            .ok_or(AndroidAttestationError::MissingKeyOrigin)?;

        if key_origin != KM_ORIGIN_GENERATED {
            return Err(AndroidAttestationError::KeyNotGeneratedInSecureHardware);
        }

        if cert_chain
            .session_cert()
            .attestation_application_id()
            .is_some_and(AttestationApplicationId::is_unknown_package)
        {
            return Err(AndroidAttestationError::UnknownAttestationPackage);
        }

        let expected_attestation_signature_digests = bundle_identifier
            .android_certificate_sha256_digest_base64()
            .ok_or(AndroidAttestationError::MissingCertificateDigest)?;

        let matches_expected_digest = expected_attestation_signature_digests
            .iter()
            .map(|digest| Base64.decode(digest))
            .collect::<Result<Vec<_>, DecodeError>>()
            .map_err(AndroidAttestationError::BadCertificateDigestEncoding)?
            .iter()
            .any(|digest| {
                cert_chain
                    .session_cert()
                    .contains_attestation_signature_digests(digest)
            });

        if !matches_expected_digest {
            return Err(AndroidAttestationError::InvalidAttestationSignatureDigest);
        }

        if !cert_chain
            .session_cert()
            .contains_package_name(&bundle_identifier.to_string())
        {
            return Err(AndroidAttestationError::InvalidPackageName);
        }

        let os_patch_level_delta =
            cert_chain
                .session_cert()
                .os_patch_level()
                .map(|os_patch_level| {
                    let now = time::OffsetDateTime::now_utc();
                    let now = u32::try_from(now.year()).expect("current UTC year is positive")
                        * 100
                        + u32::from(u8::from(now.month()));
                    now - os_patch_level
                });

        Ok(AndroidAttestationOutput {
            device_public_key: cert_chain.session_cert().public_key(),
            os_patch_level_delta,
            risk_flag: None,
        })
    }
}

/// The risk evaluator's decision as the attestation sees it: a rejection, or an allowance with
/// the sanitized name of the rule it flagged, if any.
fn risk_verdict(
    decision: AndroidRiskDecision,
) -> Result<Option<&'static str>, AndroidAttestationError> {
    match decision {
        AndroidRiskDecision::Allow => Ok(None),
        AndroidRiskDecision::Flag(reason) => Ok(Some(sanitized_risk_reason(reason))),
        AndroidRiskDecision::Reject => Err(AndroidAttestationError::RiskRejected),
        AndroidRiskDecision::RejectWithReason(reason) => Err(
            AndroidAttestationError::RiskRejectedWithReason(sanitized_risk_reason(reason)),
        ),
    }
}

fn security_level_matches_chain(
    attestation_security_level: &SecurityLevel,
    has_strong_box_chain_shape: bool,
) -> bool {
    attestation_security_level != &SecurityLevel::StrongBox || has_strong_box_chain_shape
}

impl AndroidAttestationError {
    pub fn reason_tag(&self) -> String {
        match self {
            Self::InternalRateLimitServiceTryIncr(e) => {
                format!("rate_limit_service_try_incr_{}", e.reason_tag())
            }
            Self::CertChainBuilderNew(_) => "cert_chain_builder_new".to_string(),
            Self::AnalyticsServiceNew(e) => {
                format!("analytics_service_new_{}", e.reason_tag())
            }
            Self::RevocationList(e) => {
                format!("revocation_list_{}", e.reason_tag())
            }
            Self::RateLimitExceeded => "rate_limit_exceeded".to_string(),
            Self::RiskRejected => "risk_evaluator_rejected".to_string(),
            Self::RiskRejectedWithReason(reason) => format!("risk_evaluator_rejected_{reason}"),
            Self::InvalidChallenge => "invalid_challenge".to_string(),
            Self::LowSecurityLevel => "low_security_level".to_string(),
            Self::InconsistentSecurityLevels => "inconsistent_security_levels".to_string(),
            Self::StrongBoxChainMismatch => "strong_box_chain_mismatch".to_string(),
            Self::DeviceNotLocked => "device_not_locked".to_string(),
            Self::BootNotVerified => "boot_not_verified".to_string(),
            Self::KeyNotGeneratedInSecureHardware => {
                "key_not_generated_in_secure_hardware".to_string()
            }
            Self::MissingRootOfTrust => "missing_root_of_trust".to_string(),
            Self::MissingKeyOrigin => "missing_key_origin".to_string(),
            Self::UnknownAttestationPackage => "unknown_attestation_package".to_string(),
            Self::InvalidAttestationSignatureDigest => {
                "invalid_attestation_signature_digest".to_string()
            }
            Self::InvalidPackageName => "invalid_package_name".to_string(),
            Self::CertificateRevoked => "certificate_revoked".to_string(),
            Self::MissingCertificateDigest => "missing_certificate_digest".to_string(),
            Self::BadCertificateDigestEncoding(_) => "bad_certificate_digest_encoding".to_string(),
            Self::CertChainBuilderBuildChain(e) => {
                format!("cert_chain_builder_build_chain_{}", e.reason_tag())
            }
        }
    }

    /// Client-facing policy for this failure. The code decides the HTTP status and `allowRetry`
    /// value on the wire, so every variant states explicitly how it reaches the client. The
    /// precise reason never leaves the server: it goes to the log and the `reason_tag` metric.
    #[must_use]
    pub const fn to_error_code(&self) -> ErrorCode {
        match self {
            // Server faults: 500, retryable. (Revocation list failures are fetches of Google's
            // feed; the bad base64 in `BadCertificateDigestEncoding` comes from compiled
            // server constants.)
            Self::InternalRateLimitServiceTryIncr(_)
            | Self::CertChainBuilderNew(_)
            | Self::AnalyticsServiceNew(_)
            | Self::RevocationList(_)
            | Self::BadCertificateDigestEncoding(_) => ErrorCode::InternalServerError,

            // Mixed source: only the nested error knows whether the server or the client's
            // certificate chain is at fault.
            Self::CertChainBuilderBuildChain(e) => {
                if e.is_internal_error() {
                    ErrorCode::InternalServerError
                } else {
                    ErrorCode::AttestationRejected
                }
            }

            // Transient client state: the per-day quota resets, so a later retry can succeed.
            Self::RateLimitExceeded => ErrorCode::RateLimited,

            // A device fault, not a verdict: the keystore attests every key this way until the
            // device restarts, so the client can only recover by asking the user to reboot.
            Self::UnknownAttestationPackage => ErrorCode::RebootRequired,

            // Permanent client mistake: an Android attestation for an Apple-only bundle id. Not
            // a verdict on the device, and no retry can succeed.
            Self::MissingCertificateDigest => ErrorCode::BadRequest,

            // Device/attestation rejections: permanent for this key, coarse default message.
            Self::RiskRejected
            | Self::RiskRejectedWithReason(_)
            | Self::InvalidChallenge
            | Self::LowSecurityLevel
            | Self::InconsistentSecurityLevels
            | Self::StrongBoxChainMismatch
            | Self::DeviceNotLocked
            | Self::BootNotVerified
            | Self::KeyNotGeneratedInSecureHardware
            | Self::MissingRootOfTrust
            | Self::MissingKeyOrigin
            | Self::InvalidAttestationSignatureDigest
            | Self::InvalidPackageName
            | Self::CertificateRevoked => ErrorCode::AttestationRejected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android::risk_evaluator::MAX_RISK_REASON_BYTES;

    #[test]
    fn rejects_strong_box_claim_without_strong_box_chain_shape() {
        assert!(!security_level_matches_chain(
            &SecurityLevel::StrongBox,
            false
        ));
    }

    #[test]
    fn accepts_strong_box_claim_with_strong_box_chain_shape() {
        assert!(security_level_matches_chain(
            &SecurityLevel::StrongBox,
            true
        ));
    }

    #[test]
    fn accepts_tee_without_strong_box_chain_shape() {
        assert!(security_level_matches_chain(
            &SecurityLevel::TrustedEnvironment,
            false
        ));
    }

    #[test]
    fn to_error_code_wire_policy() {
        assert_eq!(
            AndroidAttestationError::RateLimitExceeded.to_error_code(),
            ErrorCode::RateLimited
        );
        assert_eq!(
            AndroidAttestationError::MissingCertificateDigest.to_error_code(),
            ErrorCode::BadRequest
        );
        assert_eq!(
            AndroidAttestationError::UnknownAttestationPackage.to_error_code(),
            ErrorCode::RebootRequired
        );
        // Every device rejection collapses to one code so the reason can't be probed.
        assert_eq!(
            AndroidAttestationError::CertificateRevoked.to_error_code(),
            ErrorCode::AttestationRejected
        );
        assert_eq!(
            AndroidAttestationError::RiskRejected.to_error_code(),
            ErrorCode::AttestationRejected
        );
        assert_eq!(
            AndroidAttestationError::RiskRejectedWithReason("example_rule").to_error_code(),
            ErrorCode::AttestationRejected
        );
    }

    #[test]
    fn named_risk_rejections_keep_the_shared_prefix() {
        assert_eq!(
            AndroidAttestationError::RiskRejected.reason_tag(),
            "risk_evaluator_rejected"
        );
        assert_eq!(
            AndroidAttestationError::RiskRejectedWithReason("example_rule").reason_tag(),
            "risk_evaluator_rejected_example_rule"
        );
    }

    #[test]
    fn risk_decisions_reject_or_allow_with_a_sanitized_flag() {
        assert!(matches!(risk_verdict(AndroidRiskDecision::Allow), Ok(None)));
        assert!(matches!(
            risk_verdict(AndroidRiskDecision::Flag("example_rule")),
            Ok(Some("example_rule"))
        ));
        assert!(matches!(
            risk_verdict(AndroidRiskDecision::Flag("Example Rule")),
            Ok(Some("invalid_reason"))
        ));
        assert!(matches!(
            risk_verdict(AndroidRiskDecision::Reject),
            Err(AndroidAttestationError::RiskRejected)
        ));
        assert!(matches!(
            risk_verdict(AndroidRiskDecision::RejectWithReason("example_rule")),
            Err(AndroidAttestationError::RiskRejectedWithReason(
                "example_rule"
            ))
        ));
    }

    #[test]
    fn malformed_risk_reasons_are_not_forwarded() {
        assert_eq!(sanitized_risk_reason("example_rule_2"), "example_rule_2");
        assert_eq!(sanitized_risk_reason(""), "invalid_reason");
        assert_eq!(sanitized_risk_reason("Has Space"), "invalid_reason");
        assert_eq!(sanitized_risk_reason("example-rule"), "invalid_reason");
        assert_eq!(sanitized_risk_reason("Example"), "invalid_reason");
        assert_eq!(sanitized_risk_reason("r\u{e9}gle"), "invalid_reason");
        let longest: &'static str = Box::leak("a".repeat(MAX_RISK_REASON_BYTES).into_boxed_str());
        assert_eq!(sanitized_risk_reason(longest), longest);
        let long: &'static str = Box::leak("a".repeat(MAX_RISK_REASON_BYTES + 1).into_boxed_str());
        assert_eq!(sanitized_risk_reason(long), "invalid_reason");
    }
}
