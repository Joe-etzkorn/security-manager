//! Platform-independent core of Warden, a personal security suite for Windows 10 and
//! Windows 11.
//!
//! This crate holds the types and logic that do not touch the operating system, so they
//! build and test on any host: redaction of secret-bearing output and the redacting log layer,
//! calendar dates, the Windows 10 and Windows 11 platform profiles, the IPC protocol codec, the
//! change journal model, the HMAC-SHA256 integrity key and the sealed files it protects. The
//! configuration schema and the event model follow as Phase 1 continues (`THREAT_MODEL.md` §4.3).
//! The crate has no OS-specific dependencies and contains no `unsafe` code (CLAUDE.md §5.1).

#![forbid(unsafe_code)]

pub mod date;
pub mod integrity;
pub mod ipc;
pub mod journal;
pub mod log;
pub mod platform;
pub mod redact;
pub mod sealed;
