#![warn(clippy::all, clippy::pedantic, clippy::nursery)]

pub mod android;
pub mod apple;
pub mod attestation_observer;
pub mod audience_authorizer;
pub mod aws_clients;
mod bootstrap;
pub mod developer;
pub mod keys;
pub mod kinesis;
pub mod kms_jws;
mod latency;
pub mod nonces;
mod origin_verify;
pub mod routes;
pub mod server;
pub mod utils;

pub use bootstrap::{
    GatewayExtensions, GatewayOptions, start_from_env, start_from_env_with,
    start_from_env_with_android_risk_evaluator, start_from_env_with_options,
};
