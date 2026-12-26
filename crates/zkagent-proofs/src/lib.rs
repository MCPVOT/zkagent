//! `zkagent-proofs` — the proving layer.
//!
//! * [`circuit`] — the Groth16 statement and its constraints.
//! * [`prover`] — trusted setup, proving, and the on-disk key/proof format.
//!
//! The verifier lives in `zkagent-verifier` so that a checking-only deployment
//! does not need to link the prover.

#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod ceremony;
pub mod circuit;
mod keyfile;
pub mod merkle;
pub mod prover;
pub mod setup;

pub use ceremony::{
    finalize_keys, qap_evaluations, qap_variable_count, PowersOfTau, QapEvaluations, Transcript,
    TranscriptEntry, GENESIS,
};
pub use circuit::{build_circuit, public_inputs, CircuitField, PolicyConformanceCircuit};
pub use setup::{canonical_generators, setup_with_tau, SetupScalars};
