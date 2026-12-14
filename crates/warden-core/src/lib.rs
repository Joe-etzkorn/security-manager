//! Platform-independent core of Warden, a personal security suite for Windows 10 and
//! Windows 11.
//!
//! This crate holds the types and logic that do not touch the operating system, so they
//! build and test on any host: redaction of secret-bearing output today, and the platform
//! profiles, configuration, event model and change journal model as Phase 1 continues
//! (`THREAT_MODEL.md` §4.3). It has no OS-specific dependencies and contains no `unsafe`
//! code (CLAUDE.md §5.1).

#![forbid(unsafe_code)]

pub mod redact;
