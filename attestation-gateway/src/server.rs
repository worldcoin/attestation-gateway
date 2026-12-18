use std::{env, future::IntoFuture, net::SocketAddr, sync::Arc, time::Duration};

use crate::{
    GatewayExtensions, GatewayOptions,
    android::AndroidAttestationService,
    audience_authorizer::AudienceAuthorizer,
    aws_clients::AwsClients,
    kinesis::KinesisPublisher,
    nonces::{NonceDb, TokenDetailsFactory},
};
use aide::openapi::{Info, OpenApi};
use aws_sdk_kinesis::Client as KinesisClient;
use axum::Extension;
use redis::aio::ConnectionManager;
use tokio::net::TcpListener;
use tower_http::{
    compression::CompressionLayer,
    timeout::TimeoutLayer,
    trace::{DefaultMakeSpan, TraceLayer},
};

use crate::{routes, utils::GlobalConfig};

#[must_use]
pub fn get_timeout_layer(timeout: Option<u64>) -> TimeoutLayer {
    let timeout = timeout.map_or(Duration::from_secs(5), Duration::from_secs);
    TimeoutLayer::with_status_code(axum::http::StatusCode::REQUEST_TIMEOUT, timeout)
}

/// How long shutdown waits for the attestation observer. It runs alongside the 10-second
/// analytics drain, so with the HTTP drain the process still exits before ECS's 30-second
/// stop deadline.
pub const OBSERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn start(
    redis: ConnectionManager,
    aws_config: aws_config::SdkConfig,
    global_config: GlobalConfig,
    kinesis_client: KinesisClient,
    extensions: GatewayExtensions,
    options: GatewayOptions,
) {
    let GatewayExtensions {
        android_risk_evaluator,
        attestation_observer,
    } = extensions;
    let mut openapi = OpenApi {
        info: Info {
            title: "Attestation Gateway".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };

    let aws_clients = AwsClients::new(&aws_config);
    let kinesis_publisher =
        KinesisPublisher::start(kinesis_client, global_config.kinesis_stream_arn.clone());
    let nonce_db = NonceDb::new(redis.clone());
    let audience_authorizer = AudienceAuthorizer::from_config(&global_config);
    let token_details_factory = TokenDetailsFactory::from_config(&global_config);

    let android_rate_limit_per_day = env::var("ANDROID_RATE_LIMIT_PER_DAY").ok().map(|v| {
        v.parse()
            .expect("ANDROID_RATE_LIMIT_PER_DAY must be a valid isize")
    });

    let android_analytics_kinesis_stream_arn =
        env::var("KINESIS_STREAM_V1_ARN").expect("KINESIS_STREAM_V1_ARN is required");

    let android_attestation_service = AndroidAttestationService::from_defaults(
        redis.clone(),
        android_rate_limit_per_day,
        android_analytics_kinesis_stream_arn,
        android_risk_evaluator,
    )
    .await
    .expect("failed to construct Android attestation service")
    .with_android_apps(options.android_apps);

    #[expect(clippy::let_underscore_future)] // do not await, it's a handler for background tasks
    let _ = android_attestation_service.spawn_refresh_loop();

    let app = routes::handler()
        .finish_api(&mut openapi)
        .layer(Extension(nonce_db))
        .layer(Extension(token_details_factory))
        .layer(Extension(audience_authorizer))
        .layer(Extension(redis))
        .layer(Extension(openapi))
        .layer(Extension(aws_clients))
        .layer(Extension(global_config))
        .layer(Extension(Arc::clone(&attestation_observer)))
        .layer(CompressionLayer::new())
        .layer(Extension(kinesis_publisher.clone()))
        .layer(Extension(android_attestation_service))
        .layer(
            TraceLayer::new_for_http().make_span_with(DefaultMakeSpan::new().include_headers(true)),
        )
        .layer(get_timeout_layer(None))
        .layer(axum::middleware::from_fn(crate::latency::requests))
        // Outermost, so tracing, analytics and handlers never see the origin secret.
        .layer(axum::middleware::from_fn(
            crate::origin_verify::strip_header,
        ));

    let address = SocketAddr::from((
        options.listen_address,
        env::var("PORT").map_or(8000, |p| p.parse().unwrap()),
    ));
    let listener = TcpListener::bind(&address)
        .await
        .expect("Failed to bind address");

    println!("😈 Attestation gateway started on http://{address}");
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = axum::serve(listener, app.into_make_service())
        .with_graceful_shutdown(async {
            let _ = stopped.await;
        })
        .into_future();
    tokio::pin!(server);
    let result = tokio::select! {
        result = &mut server => Some(result),
        () = shutdown_signal() => {
            let _ = stop.send(());
            // Leave time for analytics to drain before ECS's default 30-second stop deadline.
            tokio::time::timeout(Duration::from_secs(10), &mut server).await.map_or_else(
                |_| {
                    tracing::warn!("HTTP shutdown deadline exceeded");
                    None
                },
                Some,
            )
        }
    };
    let ((), observer_shutdown) = tokio::join!(
        kinesis_publisher.shutdown(),
        tokio::time::timeout(OBSERVER_SHUTDOWN_TIMEOUT, attestation_observer.shutdown())
    );
    if observer_shutdown.is_err() {
        tracing::warn!("Attestation observer shutdown deadline exceeded");
    }
    drop(kinesis_publisher);
    if let Some(result) = result {
        result.expect("Failed to serve requests");
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to listen for Ctrl-C");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to listen for SIGTERM")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
