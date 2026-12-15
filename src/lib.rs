//! Pure OTLP parser: bytes -> canonical `pandion-core` Arrow batches.
//!
//! Boundaries (see `docs/PARSING.md`):
//! - No networking, runtime (`await`), auth, storage, or configuration.
//! - Accepts bounded raw payload bytes/chunks supplied by `pandion-ingest`.
//! - OTLP protocol types never escape this crate; callers only receive
//!   [`CanonicalBatch`](pandion_core::CanonicalBatch) values.
//!
//! Both OTLP/HTTP encodings are supported: protobuf (manual prost message
//! definitions, no tonic) and JSON.

#![forbid(unsafe_code)]

mod common;
mod json;
mod proto;
mod protobuf;

#[cfg(test)]
mod tests;

pub use common::{ParseLimits, WireFormat};
use pandion_core::{CanonicalBatch, PandionError, Signal};

/// Parse an OTLP export request for `signal` in `format`.
pub fn parse(
    signal: Signal,
    format: WireFormat,
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    match (signal, format) {
        (Signal::Traces, WireFormat::Protobuf) => protobuf::parse_traces(bytes, limits),
        (Signal::Metrics, WireFormat::Protobuf) => protobuf::parse_metrics(bytes, limits),
        (Signal::Logs, WireFormat::Protobuf) => protobuf::parse_logs(bytes, limits),
        (Signal::Traces, WireFormat::Json) => json::parse_traces(bytes, limits),
        (Signal::Metrics, WireFormat::Json) => json::parse_metrics(bytes, limits),
        (Signal::Logs, WireFormat::Json) => json::parse_logs(bytes, limits),
    }
}

/// Parse an OTLP protobuf `ExportTraceServiceRequest`.
pub fn parse_traces_protobuf(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    protobuf::parse_traces(bytes, limits)
}

/// Parse an OTLP protobuf `ExportMetricsServiceRequest`.
pub fn parse_metrics_protobuf(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    protobuf::parse_metrics(bytes, limits)
}

/// Parse an OTLP protobuf `ExportLogsServiceRequest`.
pub fn parse_logs_protobuf(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    protobuf::parse_logs(bytes, limits)
}

/// Parse an OTLP/JSON `ExportTraceServiceRequest`.
pub fn parse_traces_json(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    json::parse_traces(bytes, limits)
}

/// Parse an OTLP/JSON `ExportMetricsServiceRequest`.
pub fn parse_metrics_json(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    json::parse_metrics(bytes, limits)
}

/// Parse an OTLP/JSON `ExportLogsServiceRequest`.
pub fn parse_logs_json(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    json::parse_logs(bytes, limits)
}
