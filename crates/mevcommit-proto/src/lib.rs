//! Generated gRPC bindings for the mev-commit provider API.
//!
//! Source protos: `vendor/mev-commit/p2p/rpc/providerapi/v1/providerapi.proto`
//! (pinned via git submodule to upstream tag `v1.3.0-rc1`).
//!
//! The build script strips buf/openapi/google.api annotations before invoking
//! `tonic-build` so we don't need to vendor the buf-managed dependency tree
//! — annotations are openapi/HTTP-gateway metadata, not part of the gRPC ABI.

pub mod providerapi {
    pub mod v1 {
        tonic::include_proto!("providerapi.v1");
    }
}

pub use providerapi::v1 as provider;
