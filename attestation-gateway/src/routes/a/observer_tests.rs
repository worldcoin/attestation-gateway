use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use redis::{IntoConnectionInfo as _, aio::ConnectionManagerConfig};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    task::JoinHandle,
};
use tower::ServiceExt as _;

use super::*;
use crate::{
    android::{
        AllowAllAndroidRiskEvaluator, CertChainBuilder, RevocationList,
        analytics_service::AnalyticsService, rate_limit_service::RateLimitService,
    },
    utils::AndroidResponseKeys,
};

/// Redis reply for a nonce that was never issued.
const NO_NONCE: &[u8] = b"$-1\r\n";

/// Answers the one `GETDEL` for `test-nonce` with `reply`, or never answers when it is `None`.
async fn mock_nonce_db(reply: Option<Vec<u8>>) -> (ConnectionManager, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let info = format!("redis://{}", listener.local_addr().unwrap())
        .into_connection_info()
        .unwrap();
    let settings = info.redis_settings().clone().set_skip_set_lib_name();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let expected = redis::cmd("GETDEL")
            .arg("nonce:test-nonce")
            .get_packed_command();
        let mut received = vec![0; expected.len()];
        socket.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        match reply {
            Some(reply) => socket.write_all(&reply).await.unwrap(),
            None => std::future::pending().await,
        }
    });
    let client = redis::Client::open(info.set_redis_settings(settings)).unwrap();
    let config = ConnectionManagerConfig::new()
        .set_connection_timeout(Some(Duration::from_secs(2)))
        .set_response_timeout(Some(Duration::from_secs(2)));
    let connection = ConnectionManager::new_with_config(client, config)
        .await
        .unwrap();
    (connection, server)
}

async fn test_router() -> (Router, JoinHandle<()>) {
    test_router_with(Some(NO_NONCE.to_vec())).await
}

async fn test_router_with(nonce_reply: Option<Vec<u8>>) -> (Router, JoinHandle<()>) {
    let (redis, nonce_server) = mock_nonce_db(nonce_reply).await;
    let mut revocations = mockito::Server::new_async().await;
    let revocation_mock = revocations
        .mock("GET", "/status")
        .with_body(r#"{"entries":{}}"#)
        .create_async()
        .await;
    let revocation_list = RevocationList::connect(format!("{}/status", revocations.url()))
        .await
        .unwrap();
    revocation_mock.assert_async().await;
    drop(revocations);

    let android = AndroidAttestationService::new(
        CertChainBuilder::new_from_default_pem().unwrap(),
        revocation_list,
        RateLimitService::new(redis.clone(), None),
        AnalyticsService::new("arn:aws:kinesis:us-west-1:000000000000:stream:unused".to_string())
            .await
            .unwrap(),
        std::sync::Arc::new(AllowAllAndroidRiskEvaluator),
    );
    let aws_config = aws_config::SdkConfig::builder()
        .behavior_version(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new("us-west-1"))
        .build();
    let global_config = GlobalConfig {
        android_default_keys: AndroidResponseKeys {
            outer_jwe_private_key: String::new(),
            inner_jws_public_key: String::new(),
        },
        android_world_app_keys: None,
        android_world_id_keys: None,
        apple_keys_dynamo_table_name: String::new(),
        developer_inner_jwks_url: None,
        enabled_bundle_identifiers: vec![BundleIdentifier::ComWorldcoinStaging],
        log_client_errors: false,
        kinesis_stream_arn: None,
        apple_root_ca_pem: Vec::new(),
        aud_whitelist: Vec::new(),
        jwt_issuer: String::new(),
        token_exp_max_by_aud: std::collections::HashMap::new(),
    };
    let router: Router = crate::routes::handler().into();
    let router = router
        .layer(Extension(NonceDb::new(redis.clone())))
        .layer(Extension(redis))
        .layer(Extension(android))
        .layer(Extension(AwsClients::new(&aws_config)))
        .layer(Extension(global_config));
    (router, nonce_server)
}

fn android_request(bundle: &str) -> Value {
    json!({
        "bundle_identifier": bundle,
        "nonce": "test-nonce",
        "app_version": "1.0.0",
        "android_attestation": ["certificate"]
    })
}

async fn post(router: &Router, body: Value) -> Response {
    router
        .clone()
        .oneshot(
            Request::post("/a")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[derive(Clone, Default)]
struct RecordingObserver {
    records: Arc<Mutex<Vec<Record>>>,
    /// Observations begun and not yet dropped.
    live: Arc<AtomicUsize>,
}

#[derive(Debug, Clone, PartialEq)]
struct Record {
    bundle_identifier: BundleIdentifier,
    platform: Option<Platform>,
    extensions: Map<String, Value>,
    outcome: Option<AttestationOutcome>,
}

struct RecordingObservation {
    records: Arc<Mutex<Vec<Record>>>,
    index: usize,
    live: Arc<AtomicUsize>,
}

impl Drop for RecordingObservation {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl AttestationObserver for RecordingObserver {
    fn begin(
        &self,
        context: AttestationRequestContext<'_>,
    ) -> Option<Box<dyn crate::attestation_observer::AttestationObservation>> {
        let mut records = self.records.lock().unwrap();
        records.push(Record {
            bundle_identifier: context.bundle_identifier.clone(),
            platform: context.platform,
            extensions: context.extensions,
            outcome: None,
        });
        self.live.fetch_add(1, Ordering::SeqCst);
        Some(Box::new(RecordingObservation {
            records: Arc::clone(&self.records),
            index: records.len() - 1,
            live: Arc::clone(&self.live),
        }))
    }
}

impl crate::attestation_observer::AttestationObservation for RecordingObservation {
    fn finish(self: Box<Self>, outcome: AttestationOutcome) {
        self.records.lock().unwrap()[self.index].outcome = Some(outcome);
    }
}

impl RecordingObserver {
    fn layer(&self, router: Router) -> Router {
        let observer: Arc<dyn AttestationObserver> = Arc::new(self.clone());
        router.layer(Extension(observer))
    }

    fn take(&self) -> Vec<Record> {
        std::mem::take(&mut *self.records.lock().unwrap())
    }
}

#[tokio::test]
async fn observer_receives_unrecognized_fields_and_the_outcome() {
    let (router, nonce_server) = test_router().await;
    let observer = RecordingObserver::default();
    let observed_router = observer.layer(router.clone());

    // A disabled bundle is rejected before the nonce, with or without an observer.
    let mut request = android_request("org.world.id");
    request["client_field"] = json!("opaque");
    let without_observer = post(&router, request.clone()).await;
    let with_observer = post(&observed_router, request).await;
    assert_eq!(with_observer.status(), StatusCode::FORBIDDEN);
    assert_eq!(without_observer.status(), with_observer.status());
    assert_eq!(
        axum::body::to_bytes(without_observer.into_body(), 4096)
            .await
            .unwrap(),
        axum::body::to_bytes(with_observer.into_body(), 4096)
            .await
            .unwrap()
    );

    let mut request = android_request("com.worldcoin.staging");
    request["client_field"] = json!("opaque");
    request["nested"] = json!({"n": 1});
    assert_eq!(
        post(&observed_router, request).await.status(),
        StatusCode::BAD_REQUEST
    );
    nonce_server.await.unwrap();

    let mut extensions = Map::new();
    extensions.insert("client_field".to_string(), json!("opaque"));
    let forbidden = Record {
        bundle_identifier: BundleIdentifier::OrgWorldId,
        platform: Some(Platform::Android),
        extensions: extensions.clone(),
        outcome: Some(AttestationOutcome::Rejected {
            code: ErrorCode::Forbidden,
            reason: None,
        }),
    };
    extensions.insert("nested".to_string(), json!({"n": 1}));
    let nonce_not_found = Record {
        bundle_identifier: BundleIdentifier::ComWorldcoinStaging,
        platform: Some(Platform::Android),
        extensions,
        outcome: Some(AttestationOutcome::Rejected {
            code: ErrorCode::NonceNotFound,
            reason: None,
        }),
    };
    assert_eq!(observer.take(), [forbidden, nonce_not_found]);
}

#[tokio::test]
async fn observer_sees_the_platform_and_known_fields_stay_private() {
    let (router, nonce_server) = test_router().await;
    let observer = RecordingObserver::default();
    let router = observer.layer(router);

    let mut ios = android_request("org.world.id");
    ios.as_object_mut().unwrap().remove("android_attestation");
    ios["apple_attestation"] = json!("attestation");
    let mut both = android_request("org.world.id");
    both["apple_attestation"] = json!("attestation");
    for request in [ios, both] {
        assert_eq!(post(&router, request).await.status(), StatusCode::FORBIDDEN);
    }

    let records = observer.take();
    assert_eq!(
        records.iter().map(|r| r.platform).collect::<Vec<_>>(),
        [Some(Platform::AppleIOS), None]
    );
    // Fields the gateway interprets never reach the observer.
    assert!(records.iter().all(|r| r.extensions.is_empty()));

    nonce_server.abort();
    assert!(nonce_server.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn bodies_over_the_cap_are_rejected_before_the_observer() {
    let (router, nonce_server) = test_router().await;
    let observer = RecordingObserver::default();
    let router = observer.layer(router);

    let sized = |len: usize| {
        let mut request = android_request("org.world.id");
        let base = request.to_string().len() + r#","padding":"""#.len();
        request["padding"] = json!("A".repeat(len - base));
        assert_eq!(request.to_string().len(), len);
        request
    };
    assert_eq!(
        post(&router, sized(MAX_BODY_BYTES)).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(observer.take().len(), 1);
    assert_eq!(
        post(&router, sized(MAX_BODY_BYTES + 1)).await.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert!(observer.take().is_empty());

    nonce_server.abort();
    assert!(nonce_server.await.unwrap_err().is_cancelled());
}

#[test]
fn unrecognized_fields_are_collected_without_changing_known_fields() {
    let request: super::Request = serde_json::from_value(json!({
        "nonce": "n",
        "exp": 1_700_000_000,
        "app_version": "1.0.0",
        "bundle_identifier": "com.worldcoin.staging",
        "android_attestation": ["leaf"],
        "device_model": null,
        "client_field": "opaque",
    }))
    .unwrap();
    assert_eq!(request.exp, Some(1_700_000_000));
    assert_eq!(
        request.android_attestation.as_deref(),
        Some(&["leaf".to_string()][..])
    );
    assert_eq!(request.device_model, None);
    assert_eq!(
        request.extensions.keys().collect::<Vec<_>>(),
        ["client_field"]
    );
}

/// Redis reply holding the token details stored for `test-nonce` by `/c`.
fn issued_nonce() -> Vec<u8> {
    let details = json!({"aud": "toolsforhumanity.com", "exp_max": 4_102_444_800_i64}).to_string();
    format!("${}\r\n{details}\r\n", details.len()).into_bytes()
}

#[tokio::test]
async fn observer_gets_the_android_reason_the_client_never_sees() {
    let (router, nonce_server) = test_router_with(Some(issued_nonce())).await;
    let observer = RecordingObserver::default();
    let router = observer.layer(router);

    // "certificate" is not a DER certificate, so the chain cannot be built.
    let response = post(&router, android_request("com.worldcoin.staging")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body = std::str::from_utf8(&body).unwrap();
    nonce_server.await.unwrap();

    let [record] = &observer.take()[..] else {
        panic!("expected one observation");
    };
    let Some(AttestationOutcome::Rejected {
        code,
        reason: Some(reason),
    }) = &record.outcome
    else {
        panic!(
            "expected a rejection with a reason, got {:?}",
            record.outcome
        );
    };
    assert_eq!(*code, ErrorCode::AttestationRejected);
    assert!(
        reason.starts_with("cert_chain_builder_build_chain_"),
        "{reason}"
    );
    assert!(body.contains("attestation_rejected"), "{body}");
    assert!(!body.contains(reason.as_str()), "{body}");
}

#[tokio::test]
async fn internal_errors_are_reported_as_failed() {
    let (router, nonce_server) = test_router_with(Some(b"-ERR unavailable\r\n".to_vec())).await;
    let observer = RecordingObserver::default();
    let router = observer.layer(router);

    let response = post(&router, android_request("com.worldcoin.staging")).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    nonce_server.await.unwrap();

    let records = observer.take();
    assert_eq!(
        records
            .iter()
            .map(|r| r.outcome.clone())
            .collect::<Vec<_>>(),
        [Some(AttestationOutcome::Failed { reason: None })]
    );
}

#[tokio::test]
async fn a_cancelled_request_drops_its_observation_without_an_outcome() {
    let (router, nonce_server) = test_router_with(None).await;
    let observer = RecordingObserver::default();
    let router = observer
        .layer(router)
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_millis(100),
        ));

    let response = post(&router, android_request("com.worldcoin.staging")).await;
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);

    let records = observer.take();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].outcome, None);
    assert_eq!(observer.live.load(Ordering::SeqCst), 0);

    nonce_server.abort();
    assert!(nonce_server.await.unwrap_err().is_cancelled());
}

#[test]
fn outcomes_map_from_the_issuance_result() {
    let error = |code, reason: Option<&str>| -> Result<(), IssueError> {
        Err(IssueError {
            error: RequestError {
                code,
                details: None,
            },
            reason: reason.map(str::to_string),
        })
    };
    assert_eq!(
        outcome(&Ok::<_, IssueError>(())),
        AttestationOutcome::Issued
    );
    assert_eq!(
        outcome(&error(
            ErrorCode::InternalServerError,
            Some("revocation_list_fetch")
        )),
        AttestationOutcome::Failed {
            reason: Some("revocation_list_fetch".to_string())
        }
    );
    assert_eq!(
        outcome(&error(
            ErrorCode::AttestationRejected,
            Some("risk_evaluator_rejected")
        )),
        AttestationOutcome::Rejected {
            code: ErrorCode::AttestationRejected,
            reason: Some("risk_evaluator_rejected".to_string())
        }
    );
}
