//! Pure OTLP parser: bytes -> canonical `pandion-core` Arrow batches.
//!
//! Boundaries (see `docs/PARSING.md`):
//! - No networking, runtime (`await`), auth, storage, or configuration.
//! - Accepts bounded raw payload bytes/chunks supplied by `pandion-ingest`.
//! - Writing directly into pooled Arrow builders; no OTLP protocol types escape
//!   this crate.
//!
//! Planned dependencies (not yet wired): `pandion-core`, `prost`, `arrow-*`.
