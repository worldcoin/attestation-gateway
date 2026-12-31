//! Deployment hook that observes `POST /a` requests and their outcome without changing either.

use std::{future::Future, pin::Pin};

use serde_json::{Map, Value};

use crate::utils::{BundleIdentifier, ErrorCode, Platform};

/// Request facts handed to [`AttestationObserver::begin`] before issuance.
pub struct AttestationRequestContext<'a> {
    pub bundle_identifier: &'a BundleIdentifier,
    /// `None` when the request carries both attestations or neither.
    pub platform: Option<Platform>,
    /// Top-level request fields the Gateway does not interpret, moved out of the request.
    pub extensions: Map<String, Value>,
}

/// How issuance ended for an observed request.
///
/// `reason` is the server-side cause, such as `boot_not_verified`, the same tag the
/// `attestation_gateway.android_error` metric carries. The client never sees it: several
/// reasons share one client-visible code so that rejections don't aid attestation probing.
/// It is `None` when the code alone says what happened, for example `nonce_not_found`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttestationOutcome {
    Issued,
    /// The request was refused with a client-visible error code.
    Rejected {
        code: ErrorCode,
        reason: Option<String>,
    },
    /// Issuance failed with an internal error.
    Failed {
        reason: Option<String>,
    },
}

/// One observed request.
///
/// The Gateway calls [`Self::finish`] once issuance returns. When the request is cancelled
/// first, for example by the request timeout, the observation is dropped without `finish`.
pub trait AttestationObservation: Send {
    /// Runs before [`Self::finish`] when the Android risk evaluator allowed the request with a
    /// flag. `reason` is `risk_evaluator_flagged_<name>`, the tag the
    /// `attestation_gateway.android_risk_flagged` metric carries. Issuance can still fail or be
    /// rejected afterwards for another reason; `finish` reports that outcome. Ignored by default.
    fn flagged(&mut self, _reason: &str) {}

    fn finish(self: Box<Self>, outcome: AttestationOutcome);
}

/// Observes `POST /a` without affecting the response.
///
/// The default deployment uses [`NoopAttestationObserver`]. A deployment can supply its own
/// through [`crate::GatewayExtensions`].
///
/// Implementations must not panic: release builds abort on panic, so a panic in [`Self::begin`]
/// or [`AttestationObservation::finish`] stops the whole process, not just the request.
pub trait AttestationObserver: Send + Sync {
    /// Runs for every `/a` request whose body parses, before any check, so rejected requests
    /// are observed too. It is on the request path and must not block or wait on I/O.
    fn begin(
        &self,
        context: AttestationRequestContext<'_>,
    ) -> Option<Box<dyn AttestationObservation>>;

    /// Runs once after the server stops accepting requests, alongside the analytics drain.
    /// The Gateway stops waiting after [`crate::server::OBSERVER_SHUTDOWN_TIMEOUT`].
    fn shutdown(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::ready(()))
    }
}

/// Observes nothing.
#[derive(Debug, Default)]
pub struct NoopAttestationObserver;

impl AttestationObserver for NoopAttestationObserver {
    fn begin(
        &self,
        _context: AttestationRequestContext<'_>,
    ) -> Option<Box<dyn AttestationObservation>> {
        None
    }
}
