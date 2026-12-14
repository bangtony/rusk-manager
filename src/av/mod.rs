//! Rusk Manager's security engine: an implementation of the "Windows Malware Detection Engine"
//! guide (2026-12-14) inside the Task Manager — process heuristics with evidence and scoring,
//! signatures, persistence inventory with baseline / diff, network metadata, drivers and
//! posture, a file scanner, targeted memory scans, ransomware and resource-abuse detectors, event
//! log timeline, quarantine, exceptions, the threat reference catalog and reports.

pub mod catalog;
pub mod elevate;
pub mod engine;
pub mod exceptions;
pub mod filescan;
pub mod integrity;
pub mod memscan;
pub mod model;
pub mod network;
pub mod pe;
pub mod persistence;
pub mod procinfo2;
pub mod procrules;
pub mod quarantine;
pub mod ransom;
pub mod report;
pub mod resource;
pub mod score;
pub mod sig;
pub mod timeline;
pub mod util;
