use std::sync::Arc;

use crate::aws_clients::AwsClients;

use axum::{Extension, Json, http::HeaderMap};
use base64::{Engine, engine::general_purpose::STANDARD as Base64};
use josekit::jwt::JwtPayload;
use openssl::{
    bn::BigNum,
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::PKey,
    sha::sha256,
};
use redis::aio::ConnectionManager;
use schemars::JsonSchema;
use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::{
    android::{AndroidAttestationError, AndroidAttestationInput, AndroidAttestationService},
    apple,
    attestation_observer::{AttestationObserver, AttestationOutcome, AttestationRequestContext},
    keys, kms_jws,
    nonces::{NonceDb, NonceDbError, TokenDetails},
    utils::{
        BundleIdentifier, ClientException, ErrorCode, GlobalConfig, Platform, RequestError,
        client_session_id,
    },
};

fn headers_to_map(headers: &HeaderMap) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::<String, String>::new();
    for (name, value) in headers.iter() {
        if let Ok(v) = value.to_str() {
            map.entry(name.as_str().to_string())
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(v);
                })
                .or_insert_with(|| v.to_string());
        }
    }
    map
}

fn bad_request(details: impl Into<String>) -> RequestError {
    let details = details.into();
    tracing::warn!(endpoint = "/a", message = %details);
    RequestError {
        code: ErrorCode::BadRequest,
        details: Some(details),
    }
}

/// An `/a` failure and its server-side reason. The client gets only `error`; the reason goes
/// to the attestation observer.
struct IssueError {
    error: RequestError,
    reason: Option<String>,
}

impl From<RequestError> for IssueError {
    fn from(error: RequestError) -> Self {
        Self {
            error,
            reason: None,
        }
    }
}

/// The observer's view of how issuance ended.
fn outcome<T>(result: &Result<T, IssueError>) -> AttestationOutcome {
    match result {
        Ok(_) => AttestationOutcome::Issued,
        Err(IssueError { error, reason }) if error.code == ErrorCode::InternalServerError => {
            AttestationOutcome::Failed {
                reason: reason.clone(),
            }
        }
        Err(IssueError { error, reason }) => AttestationOutcome::Rejected {
            code: error.code,
            reason: reason.clone(),
        },
    }
}

/// Upper bound for `/a` request bodies, well above current requests. Larger bodies get `413`
/// before the handler runs, in place of axum's 2 MB default.
pub const MAX_BODY_BYTES: usize = 128 * 1024;

// Not `Debug` or `Serialize`: `extensions` holds client fields the gateway does not log.
#[derive(serde::Deserialize, JsonSchema)]
pub struct Request {
    pub nonce: String,
    pub exp: Option<i64>,
    pub app_version: String,
    pub bundle_identifier: BundleIdentifier,
    pub apple_attestation: Option<String>,
    pub android_attestation: Option<Vec<String>>,
    pub device_model: Option<String>,
    /// Fields the gateway does not interpret, handed to the deployment's attestation observer.
    #[serde(flatten)]
    pub extensions: Map<String, Value>,
}

#[derive(Debug, serde::Deserialize, serde::Serialize, JsonSchema)]
pub struct Response {
    pub integrity_token: String,
}

#[derive(Debug)]
pub struct IntegrityTokenPayload {
    pub v: String,
    pub platform: Platform,
    pub app_version: String,
    pub aud: String,
    pub cnf: Vec<u8>,
    pub pass: bool,
    pub exp: i64,
}

impl IntegrityTokenPayload {
    pub fn generate(&self, issuer: &str) -> Result<JwtPayload, RequestError> {
        // The key comes from a validated attestation, but nothing upstream pins its curve, so
        // a non-P-256 key is a client problem, not a server fault.
        if self.cnf.len() != 65 {
            return Err(bad_request("Invalid device public key"));
        }

        let cnf_ec_key = EcKey::from_public_key_affine_coordinates(
            &EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap(),
            &BigNum::from_slice(&self.cnf[1..33]).unwrap(),
            &BigNum::from_slice(&self.cnf[33..65]).unwrap(),
        )
        .map_err(|_| bad_request("Invalid device public key"))?;

        let cnf_pkey =
            PKey::from_ec_key(cnf_ec_key).map_err(|_| bad_request("Invalid device public key"))?;

        self.build_payload(issuer, &cnf_pkey).map_err(|e| {
            tracing::error!(error = ?e, "Error generating integrity token payload");
            RequestError {
                code: ErrorCode::InternalServerError,
                details: None,
            }
        })
    }

    fn build_payload(
        &self,
        issuer: &str,
        cnf_pkey: &PKey<openssl::pkey::Public>,
    ) -> eyre::Result<JwtPayload> {
        let cnf_key_id = Base64.encode(sha256(&self.cnf));
        let cnf_jwk = keys::public_key_to_jwk(cnf_pkey, Some(cnf_key_id))?;

        let mut cfn = josekit::Map::new();
        cfn.insert("jwk".to_string(), josekit::Value::Object(cnf_jwk.into()));

        let mut payload = JwtPayload::new();
        payload.set_claim(
            "iat",
            Some(josekit::Value::Number(
                OffsetDateTime::now_utc().unix_timestamp().into(),
            )),
        )?;
        payload.set_issuer(issuer);
        payload.set_claim("exp", Some(josekit::Value::Number(self.exp.into())))?;
        payload.set_claim("v", Some(josekit::Value::String(self.v.clone())))?;
        payload.set_claim(
            "app_version",
            Some(josekit::Value::String(self.app_version.clone())),
        )?;
        payload.set_claim(
            "platform",
            Some(josekit::Value::String(self.platform.to_string())),
        )?;
        payload.set_claim("aud", Some(josekit::Value::String(self.aud.clone())))?;
        payload.set_claim("cnf", Some(josekit::Value::Object(cfn)))?;
        payload.set_claim("pass", Some(josekit::Value::Bool(self.pass)))?;

        Ok(payload)
    }
}

fn map_android_attestation_error(e: &AndroidAttestationError, session_id: &str) -> RequestError {
    metrics::counter!("attestation_gateway.android_error", "reason" => e.reason_tag()).increment(1);

    let code = e.to_error_code();
    if code == ErrorCode::InternalServerError {
        tracing::error!(error = ?e, "Error validating Android attestation");
    } else {
        // The precise verify failure stays server-side so rejection reasons don't aid
        // attestation probing.
        tracing::warn!(endpoint = "/a", session_id = %session_id, message = %e);
    }

    RequestError {
        code,
        details: None,
    }
}

fn infer_platform(request: &Request) -> Result<Platform, RequestError> {
    let has_android = request.android_attestation.is_some();
    let has_apple = request.apple_attestation.is_some();

    if has_android && has_apple {
        return Err(bad_request(
            "Conflicting attestation fields for platform inference.",
        ));
    }

    if has_android {
        return Ok(Platform::Android);
    }

    if has_apple {
        return Ok(Platform::AppleIOS);
    }

    Err(bad_request(
        "Could not infer platform from attestation fields.",
    ))
}

async fn validate_android_attestation_and_get_device_public_key(
    android_attestation: &mut AndroidAttestationService,
    headers: &HeaderMap,
    request: &Request,
    token_details: &TokenDetails,
    session_id: &str,
    risk_flag: &mut Option<String>,
) -> Result<Vec<u8>, IssueError> {
    let raw_cert_chain = request
        .android_attestation
        .as_ref()
        .ok_or_else(|| bad_request("Android attestation is required"))?;
    let request_headers = headers_to_map(headers);

    let attestation_output = crate::latency::measure(
        "attestation_verify",
        android_attestation.verify(AndroidAttestationInput {
            raw_cert_chain,
            nonce: &request.nonce,
            requested_exp: request.exp,
            app_version: &request.app_version,
            bundle_identifier: &request.bundle_identifier,
            device_model: request.device_model.as_deref(),
            request_headers: &request_headers,
            token_details,
        }),
    )
    .await
    .map_err(|e| IssueError {
        error: map_android_attestation_error(&e, session_id),
        reason: Some(e.reason_tag()),
    })?;

    if let Some(os_patch_level_delta) = attestation_output.os_patch_level_delta {
        metrics::gauge!("attestation_gateway.android_os_patch_level_delta")
            .set(f64::from(os_patch_level_delta));
    } else {
        metrics::counter!("attestation_gateway.android_missing_os_patch_level").increment(1);
    }

    if let Some(name) = attestation_output.risk_flag {
        let reason = format!("risk_evaluator_flagged_{name}");
        metrics::counter!("attestation_gateway.android_risk_flagged", "reason" => reason.clone())
            .increment(1);
        *risk_flag = Some(reason);
    }

    Ok(attestation_output.device_public_key)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Axum extracts independent gateway services"
)]
pub async fn handler(
    Extension(global_config): Extension<GlobalConfig>,
    Extension(redis): Extension<ConnectionManager>,
    Extension(nonce_db): Extension<NonceDb>,
    Extension(android_attestation): Extension<AndroidAttestationService>,
    Extension(aws_clients): Extension<AwsClients>,
    observer: Option<Extension<Arc<dyn AttestationObserver>>>,
    headers: HeaderMap,
    Json(mut request): Json<Request>,
) -> Result<Json<Response>, RequestError> {
    let extensions = std::mem::take(&mut request.extensions);
    let observation = observer.and_then(|Extension(observer)| {
        observer.begin(AttestationRequestContext {
            bundle_identifier: &request.bundle_identifier,
            platform: infer_platform(&request).ok(),
            extensions,
        })
    });

    let mut risk_flag = None;
    #[expect(
        clippy::large_futures,
        reason = "Keeping credential issuance inline avoids a per-request allocation"
    )]
    let result = issue_credential(
        global_config,
        redis,
        nonce_db,
        android_attestation,
        aws_clients,
        headers,
        request,
        &mut risk_flag,
    )
    .await;

    if let Some(mut observation) = observation {
        if let Some(reason) = &risk_flag {
            observation.flagged(reason);
        }
        observation.finish(outcome(&result));
    }
    result.map_err(|error| error.error)
}

#[expect(
    clippy::too_many_arguments,
    reason = "The gateway services plus the sink for the risk evaluator's flag"
)]
async fn issue_credential(
    global_config: GlobalConfig,
    mut redis: ConnectionManager,
    mut nonce_db: NonceDb,
    mut android_attestation: AndroidAttestationService,
    aws_clients: AwsClients,
    headers: HeaderMap,
    request: Request,
    risk_flag: &mut Option<String>,
) -> Result<Json<Response>, IssueError> {
    let session_id = client_session_id(&headers);
    let tracing_span =
        tracing::span!(tracing::Level::DEBUG, "a", endpoint = "/a", session_id = %session_id);
    let _enter = tracing_span.enter();

    global_config.require_enabled_bundle(&request.bundle_identifier)?;

    let token_details = crate::latency::measure(
        "nonce_consume",
        nonce_db.consume_nonce(&request.nonce),
    )
    .await
    .map_err(|e| {
        if matches!(e, NonceDbError::NonceNotFound) {
            tracing::warn!(endpoint = "/a", session_id = %session_id, message = "Nonce not found");
            RequestError {
                code: ErrorCode::NonceNotFound,
                details: None,
            }
        } else {
            tracing::error!(error = ?e, "Error consuming token nonce");

            RequestError {
                code: ErrorCode::InternalServerError,
                details: Some("Error consuming token nonce".to_string()),
            }
        }
    })?;

    let challenge = format!("n={},av={}", request.nonce, request.app_version);
    let platform = infer_platform(&request)?;
    crate::latency::set_platform(match platform {
        Platform::Android => "android",
        Platform::AppleIOS => "ios",
    });

    let device_public_key = match platform {
        Platform::AppleIOS => {
            let apple_attestation = request
                .apple_attestation
                .ok_or_else(|| bad_request("Apple attestation is required"))?;

            validate_apple_attestation_and_get_device_public_key(
                &global_config.apple_root_ca_pem,
                &challenge,
                &request.bundle_identifier,
                apple_attestation,
            )?
        }
        Platform::Android => {
            validate_android_attestation_and_get_device_public_key(
                &mut android_attestation,
                &headers,
                &request,
                &token_details,
                session_id,
                risk_flag,
            )
            .await?
        }
    };

    metrics::counter!("attestation_gateway.attestation", "platform" => platform.to_string())
        .increment(1);

    let exp = match request.exp {
        Some(exp) if exp > token_details.exp_max => {
            return Err(bad_request("Exp is greater than token exp max").into());
        }
        Some(exp) => exp,
        None => token_details.exp_max,
    };
    let integrity_token = generate_integrity_token(
        &mut redis,
        &aws_clients.kms,
        &global_config.jwt_issuer,
        IntegrityTokenPayload {
            v: "1".to_string(),
            platform,
            app_version: request.app_version,
            aud: token_details.aud,
            cnf: device_public_key,
            pass: true,
            exp,
        },
    )
    .await?;

    Ok(Json(Response { integrity_token }))
}

fn validate_apple_attestation_and_get_device_public_key(
    apple_root_ca_pem: &[u8],
    challenge: &str,
    bundle_identifier: &BundleIdentifier,
    apple_attestation: String,
) -> Result<Vec<u8>, RequestError> {
    let app_id = bundle_identifier
        .apple_app_id()
        .ok_or_else(|| bad_request("Invalid bundle identifier"))?;

    let allowed_aaguid_vec = apple::AAGUID::allowed_for_bundle_identifier(bundle_identifier)
        .map_err(|_| bad_request("Invalid bundle identifier"))?;

    // Canonical App ID only: the re-signed-build allow-list is intentionally scoped to the
    // `/g` token flow (via `apple_accepted_app_ids`); this `/a` route is unchanged.
    // The precise failure stays server-side (mirrors the Android mapping above): the client
    // gets only a coarse code so rejection reasons don't aid attestation probing.
    let initial_attestation = crate::latency::measure_sync("attestation_verify", || {
        apple::decode_and_validate_initial_attestation(
            apple_attestation,
            challenge,
            &[app_id],
            allowed_aaguid_vec.as_slice(),
            apple_root_ca_pem,
        )
    })
    .map_err(|e| {
        // Client-caused failures are marked `ClientException` inside the apple module; a bare
        // error is a server fault.
        let code = if let Some(client_error) = e.downcast_ref::<ClientException>() {
            tracing::warn!(endpoint = "/a", error_code = %client_error.code, message = "Apple attestation rejected");
            client_error.code
        } else {
            tracing::error!(error = ?e, "Error validating Apple attestation");
            ErrorCode::InternalServerError
        };
        metrics::counter!("attestation_gateway.apple_error", "reason" => code.to_string())
            .increment(1);
        RequestError {
            code,
            details: None,
        }
    })?;

    Ok(initial_attestation.key_public_key)
}

async fn generate_integrity_token(
    redis: &mut ConnectionManager,
    kms_client: &aws_sdk_kms::Client,
    issuer: &str,
    integrity_token_payload: IntegrityTokenPayload,
) -> Result<String, RequestError> {
    let integrity_token_payload = integrity_token_payload.generate(issuer)?;

    let kms_key = crate::latency::measure(
        "signing_key_fetch",
        keys::fetch_active_key(redis, kms_client),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "Error fetching active key");
        RequestError {
            code: ErrorCode::InternalServerError,
            details: None,
        }
    })?;

    let integrity_token = crate::latency::measure(
        "token_sign",
        kms_jws::generate_output_token(
            kms_client,
            kms_key.key_definition.arn,
            integrity_token_payload,
        ),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "Error generating output token");
        RequestError {
            code: ErrorCode::InternalServerError,
            details: None,
        }
    })?;

    Ok(integrity_token)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_request() -> Request {
        Request {
            nonce: "nonce".to_string(),
            exp: None,
            app_version: "1.0.0".to_string(),
            bundle_identifier: BundleIdentifier::OrgWorldId,
            apple_attestation: None,
            android_attestation: None,
            device_model: None,
            extensions: Map::new(),
        }
    }

    #[test]
    fn infer_platform_android_from_android_attestation() {
        let mut request = base_request();
        request.android_attestation = Some(vec!["cert".to_string()]);
        assert_eq!(infer_platform(&request).unwrap(), Platform::Android);
    }

    #[test]
    fn infer_platform_ios_from_apple_attestation() {
        let mut request = base_request();
        request.apple_attestation = Some("attestation".to_string());
        assert_eq!(infer_platform(&request).unwrap(), Platform::AppleIOS);
    }

    #[test]
    fn infer_platform_rejects_both_attestations() {
        let mut request = base_request();
        request.android_attestation = Some(vec!["cert".to_string()]);
        request.apple_attestation = Some("attestation".to_string());
        assert_eq!(
            infer_platform(&request).unwrap_err().code,
            ErrorCode::BadRequest
        );
    }

    #[test]
    fn headers_to_map_joins_duplicate_header_values() {
        use axum::http::{HeaderMap, HeaderValue};

        let mut headers = HeaderMap::new();
        headers.insert("header-1", HeaderValue::from_static("value-1"));
        headers.append("header-1", HeaderValue::from_static("value-1b"));
        headers.insert("header-2", HeaderValue::from_static("value-2"));

        let map = headers_to_map(&headers);
        assert_eq!(map["header-1"], "value-1, value-1b");
        assert_eq!(map["header-2"], "value-2");
    }

    #[test]
    fn integrity_token_numeric_dates_are_integers() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let private_key = EcKey::generate(&group).unwrap();
        let public_key = EcKey::from_public_key(&group, private_key.public_key()).unwrap();
        let cnf_pkey = PKey::from_ec_key(public_key).unwrap();
        let exp = OffsetDateTime::now_utc().unix_timestamp() + 60;
        let payload = IntegrityTokenPayload {
            v: "1".to_string(),
            platform: Platform::AppleIOS,
            app_version: "1.0.0".to_string(),
            aud: "test".to_string(),
            cnf: vec![0; 65],
            pass: true,
            exp,
        }
        .build_payload("issuer", &cnf_pkey)
        .unwrap();

        let iat = payload.claim("iat").unwrap().as_i64().unwrap();
        assert!(iat <= exp);
        assert_eq!(payload.claim("exp").unwrap().as_i64(), Some(exp));
        assert_eq!(payload.issuer(), Some("issuer"));
    }
}

#[cfg(test)]
mod observer_tests;
