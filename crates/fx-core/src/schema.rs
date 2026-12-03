//! The JSON Schema bundle for every record (`fx schema` prints it).
//!
//! Validate a record against `#/$defs/Fact`, `#/$defs/Finding`,
//! `#/$defs/PackRecord` or `#/$defs/SkipRecord`. The schema tests keep this file and the Rust types in
//! step; fx-core also checks what a schema cannot express (ADR-0007).

/// The bundle, JSON Schema draft 2020-12.
pub const BUNDLE: &str = include_str!("../schemas/ferrolith.schema.json");

/// The record definitions a consumer validates against.
pub const RECORDS: [&str; 4] = [
    "#/$defs/Fact",
    "#/$defs/Finding",
    "#/$defs/PackRecord",
    "#/$defs/SkipRecord",
];
