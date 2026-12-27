//! Ceremony operations over files: phase 1 of a Groth16 trusted setup.
//!
//! A ceremony is a chain of files: a powers-of-tau table every contributor rewrites and a
//! transcript every contributor appends to. These functions own the file handling and the
//! ordering (load → contribute → verify-before-write → save) so the CLI, a bot and a human
//! driver cannot diverge on what a contribution means. The cryptography lives in
//! `zkagent-proofs::ceremony`; nothing here decides a verdict of its own.
//!
//! Phase 2 (folding the table into `pk.bin` / `vk.bin`) is `keys_init`, `keys_contribute` and
//! `keys_finish`; see `docs/CEREMONY.md`.

use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};
use zkagent_core::{Policy, Receipt};
use zkagent_proofs::ceremony::{random_tau, KeyComponents};
use zkagent_proofs::prover::Keys;
use zkagent_proofs::{build_circuit, qap_evaluations, PowersOfTau, QapEvaluations, Transcript};

use crate::error::ServiceError;

/// What a ceremony step concluded.
#[derive(Debug, Clone)]
pub struct CeremonyOutcome {
    /// True when the step left a table that passes its consistency check.
    pub ok: bool,
    /// Number of powers in the table.
    pub len: usize,
    /// sha256 of the table after this step.
    pub fingerprint: String,
    /// Number of transcript entries.
    pub entries: usize,
    /// The transcript's head hash.
    pub head: String,
    /// Every problem found (empty when `ok`).
    pub problems: Vec<String>,
}

fn read_table(path: &Path) -> Result<PowersOfTau, ServiceError> {
    let bytes = fs::read(path).map_err(|e| ServiceError::io(path, e))?;
    PowersOfTau::from_bytes(&bytes).map_err(|e| ServiceError::malformed(path, e))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ServiceError> {
    // The temp+fsync+rename rule lives in one place; the ceremony files get the same
    // atomic publish as every other artifact.
    crate::ops::write_atomic(path, bytes)
}

fn write_table(path: &Path, table: &PowersOfTau) -> Result<(), ServiceError> {
    let bytes = table.to_bytes().map_err(ServiceError::Verification)?;
    write_atomic(path, &bytes)
}

fn load_transcript(path: &Path) -> Result<Transcript, ServiceError> {
    match fs::read_to_string(path) {
        Ok(text) => Transcript::from_json(&text).map_err(|e| ServiceError::malformed(path, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Transcript::new()),
        Err(e) => Err(ServiceError::io(path, e)),
    }
}

fn write_transcript(path: &Path, transcript: &Transcript) -> Result<(), ServiceError> {
    let text = transcript
        .to_json()
        .map_err(|e| ServiceError::malformed(path, e))?;
    write_atomic(path, text.as_bytes())
}

fn outcome_for(
    table: &PowersOfTau,
    transcript: &Transcript,
    problems: Vec<String>,
) -> Result<CeremonyOutcome, ServiceError> {
    Ok(CeremonyOutcome {
        ok: problems.is_empty(),
        len: table.len(),
        fingerprint: table.fingerprint().map_err(ServiceError::Verification)?,
        entries: transcript.entries.len(),
        head: transcript.head(),
        problems,
    })
}

/// Largest table `ceremony_init` will build, in powers.
///
/// The 7,442-constraint circuit needs 16,384 (`2n − 1` for its 8,192 domain); 131,072 is
/// eight times that and about 25 MB of points. Without a cap a typo (`--len 163840000`) or
/// a hostile MCP argument asks the process for tens of gigabytes and OOMs it.
pub const MAX_TABLE_POWERS: usize = 131_072;

/// Start a table of `len` powers and an empty transcript.
///
/// `len` must be at least 2 and at most [`MAX_TABLE_POWERS`]. A table shorter than phase 2
/// needs (`2n − 1` powers for an evaluation domain of `n` — 16,383 for this circuit's
/// 8,192 domain) can still be contributed to and verified; `keys_init` refuses it.
///
/// Refuses to overwrite an existing table or transcript: a mistyped re-init would destroy a
/// table a contributor has already worked on.
pub fn ceremony_init(
    table_path: &Path,
    transcript_path: &Path,
    len: usize,
) -> Result<CeremonyOutcome, ServiceError> {
    if len < 2 {
        return Err(ServiceError::Verification(
            "a powers-of-tau table needs at least two entries".to_string(),
        ));
    }
    if len > MAX_TABLE_POWERS {
        return Err(ServiceError::Verification(format!(
            "a table of {len} powers is over the {MAX_TABLE_POWERS}-power limit this build will build"
        )));
    }
    for path in [table_path, transcript_path] {
        if path.exists() {
            return Err(ServiceError::Verification(format!(
                "{} already exists: refusing to overwrite a ceremony file",
                path.display()
            )));
        }
    }
    let table = PowersOfTau::init(len);
    let transcript = Transcript::new();
    write_table(table_path, &table)?;
    write_transcript(transcript_path, &transcript)?;
    outcome_for(&table, &transcript, Vec::new())
}

/// Add one contribution to the table: a fresh scalar from OS entropy, a transcript entry,
/// then both files rewritten atomically. The scalar is never returned or stored.
pub fn ceremony_contribute(
    table_path: &Path,
    transcript_path: &Path,
    contributor: &str,
    note: &str,
    now: u64,
) -> Result<CeremonyOutcome, ServiceError> {
    let contributor = contributor.trim();
    if contributor.is_empty() {
        return Err(ServiceError::Verification(
            "a contribution needs a contributor name".to_string(),
        ));
    }
    let mut table = read_table(table_path)?;
    let mut transcript = load_transcript(transcript_path)?;

    if !table.contribute_random() {
        return Err(ServiceError::Verification(
            "the RNG produced a zero contribution; nothing was written".to_string(),
        ));
    }
    let hash = transcript
        .append(&table, contributor, note, now)
        .map_err(ServiceError::Verification)?;
    let mut problems = Vec::new();
    if !table.verify() {
        problems.push("the contributed table failed its pairing check".to_string());
    }
    if let Err(why) = transcript.verify(&table) {
        problems.push(why);
    }
    if !problems.is_empty() {
        // Nothing is persisted from a failed contribution: the caller keeps the last good table.
        return Err(ServiceError::Verification(problems.join("; ")));
    }
    write_table(table_path, &table)?;
    write_transcript(transcript_path, &transcript)?;

    let mut out = outcome_for(&table, &transcript, Vec::new())?;
    out.head = hash;
    Ok(out)
}

/// Check the table's pairing consistency, the transcript's chain, and that the table is the
/// one the transcript ends on. Never writes.
pub fn ceremony_verify(
    table_path: &Path,
    transcript_path: &Path,
) -> Result<CeremonyOutcome, ServiceError> {
    let table = read_table(table_path)?;
    let transcript = load_transcript(transcript_path)?;
    let mut problems = Vec::new();
    if !table.verify() {
        problems.push("the table failed its pairing check".to_string());
    }
    if let Err(why) = transcript.verify(&table) {
        problems.push(why);
    }
    outcome_for(&table, &transcript, problems)
}

// ------------------------------------------------------------------------ phase 2

fn ceremony_circuit() -> Result<zkagent_proofs::PolicyConformanceCircuit, ServiceError> {
    // The circuit shape is fixed by the protocol constants, so a dummy instance fits.
    let policy = Policy::new(1, 1, 1, 1, vec![0])
        .map_err(|e| ServiceError::Verification(format!("ceremony dummy policy: {e}")))?;
    let receipt = Receipt {
        total_amount: 0,
        action_count: 0,
        completed_at: 0,
        chain_id: 1,
        execution_id: 1,
        trace_root: [0u8; 32],
    };
    Ok(build_circuit(&policy, &receipt, &[]))
}

/// Start a phase-2 component key from a finished powers-of-tau table: QAP evaluations +
/// one random `(α, β, γ, δ)` from OS entropy. Refuses to overwrite an existing key.
pub fn keys_init(table_path: &Path, keys_path: &Path) -> Result<CeremonyOutcome, ServiceError> {
    if keys_path.exists() {
        return Err(ServiceError::Verification(format!(
            "{} already exists: refusing to overwrite a phase-2 key",
            keys_path.display()
        )));
    }
    let table = read_table(table_path)?;
    if !table.verify() {
        return Err(ServiceError::Verification(
            "the table does not verify: refusing to build keys from it".to_string(),
        ));
    }
    // The QAP depends only on the circuit and the table's secret; cache it keyed by the
    // table's fingerprint so a second init-keys on the same table is a load, and a different
    // table can never reuse a stale evaluation.
    let fingerprint = table.fingerprint().map_err(ServiceError::Verification)?;
    let cache = keys_path.with_extension("qap");
    let cached = fs::read(&cache).ok().and_then(|b| {
        if b.len() > 64 && std::str::from_utf8(&b[..64]).ok() == Some(fingerprint.as_str()) {
            QapEvaluations::from_bytes(&b[64..]).ok()
        } else {
            None
        }
    });
    let q = match cached {
        Some(q) => q,
        None => {
            let q =
                qap_evaluations(ceremony_circuit()?, &table).map_err(ServiceError::Verification)?;
            let mut out = fingerprint.as_bytes().to_vec();
            out.extend_from_slice(&q.to_bytes().map_err(ServiceError::Verification)?);
            write_atomic(&cache, &out)?;
            q
        }
    };
    let (a, b, c, d) = {
        let f = || random_tau().map_err(ServiceError::Verification);
        (f()?, f()?, f()?, f()?)
    };
    let comp =
        KeyComponents::initialize(&table, &q, a, b, c, d).map_err(ServiceError::Verification)?;
    let bytes = comp.to_bytes().map_err(ServiceError::Verification)?;
    write_atomic(keys_path, &bytes)?;
    Ok(CeremonyOutcome {
        fingerprint: hex::encode(Sha256::digest(&bytes)),
        ok: true,
        len: 0,
        entries: 0,
        head: String::new(),
        problems: Vec::new(),
    })
}

/// Apply one contribution to a phase-2 key: four fresh scalars from OS entropy.
pub fn keys_contribute(keys_path: &Path) -> Result<CeremonyOutcome, ServiceError> {
    let bytes = fs::read(keys_path).map_err(|e| ServiceError::io(keys_path, e))?;
    let mut comp =
        KeyComponents::from_bytes(&bytes).map_err(|e| ServiceError::malformed(keys_path, e))?;
    let (a, b, c, d) = {
        let f = || random_tau().map_err(ServiceError::Verification);
        (f()?, f()?, f()?, f()?)
    };
    if !comp.contribute(a, b, c, d) {
        return Err(ServiceError::Verification(
            "the contribution could not be applied".to_string(),
        ));
    }
    let out = comp.to_bytes().map_err(ServiceError::Verification)?;
    write_atomic(keys_path, &out)?;
    Ok(CeremonyOutcome {
        fingerprint: hex::encode(Sha256::digest(&out)),
        ok: true,
        len: 0,
        entries: 0,
        head: String::new(),
        problems: Vec::new(),
    })
}

/// Finish: turn the component key into `vk.bin` + `pk.bin`, the pair `zkagent verify` reads.
pub fn keys_finish(keys_path: &Path, out_dir: &Path) -> Result<CeremonyOutcome, ServiceError> {
    let bytes = fs::read(keys_path).map_err(|e| ServiceError::io(keys_path, e))?;
    let comp =
        KeyComponents::from_bytes(&bytes).map_err(|e| ServiceError::malformed(keys_path, e))?;
    let proving = comp.to_proving_key();
    let verifying = proving.vk.clone();
    let keys = Keys { proving, verifying };
    let vk = keys
        .verifying_key_bytes()
        .map_err(|e| ServiceError::Verification(e.to_string()))?;
    let pk = keys
        .proving_key_bytes()
        .map_err(|e| ServiceError::Verification(e.to_string()))?;
    fs::create_dir_all(out_dir).map_err(|e| ServiceError::io(out_dir, e))?;
    write_atomic(&out_dir.join("vk.bin"), &vk)?;
    write_atomic(&out_dir.join("pk.bin"), &pk)?;
    let mut h = Sha256::new();
    h.update(&vk);
    h.update(&pk);
    Ok(CeremonyOutcome {
        fingerprint: hex::encode(h.finalize()),
        ok: true,
        len: 0,
        entries: 0,
        head: String::new(),
        problems: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_contribute_verify_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let table = dir.path().join("pot.bin");
        let transcript = dir.path().join("transcript.json");

        let start = ceremony_init(&table, &transcript, 8).unwrap();
        assert!(start.ok);
        assert_eq!(start.len, 8);
        assert_eq!(start.entries, 0);

        let one = ceremony_contribute(&table, &transcript, "alice", "first", 10).unwrap();
        assert!(one.ok);
        assert_eq!(one.entries, 1);
        let two = ceremony_contribute(&table, &transcript, "bob", "", 20).unwrap();
        assert_eq!(two.entries, 2);
        assert_ne!(one.head, two.head);

        let checked = ceremony_verify(&table, &transcript).unwrap();
        assert!(checked.ok, "problems: {:?}", checked.problems);
        assert_eq!(checked.fingerprint, two.fingerprint);
    }

    #[test]
    fn a_contribution_needs_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let table = dir.path().join("pot.bin");
        let transcript = dir.path().join("transcript.json");
        ceremony_init(&table, &transcript, 4).unwrap();
        assert!(ceremony_contribute(&table, &transcript, "  ", "", 1).is_err());
        assert_eq!(ceremony_verify(&table, &transcript).unwrap().entries, 0);
    }

    #[test]
    fn re_init_refuses_to_overwrite_a_ceremony() {
        let dir = tempfile::tempdir().unwrap();
        let table = dir.path().join("pot.bin");
        let transcript = dir.path().join("transcript.json");
        ceremony_init(&table, &transcript, 8).unwrap();
        ceremony_contribute(&table, &transcript, "alice", "", 1).unwrap();
        let before = fs::read(&table).unwrap();

        assert!(ceremony_init(&table, &transcript, 8).is_err());

        assert_eq!(fs::read(&table).unwrap(), before);
        assert_eq!(ceremony_verify(&table, &transcript).unwrap().entries, 1);
    }

    /// A cached QAP whose 64-byte table fingerprint does not match the table in hand must never
    /// be trusted: the header is the only thing binding the cached evaluations to the secret.
    /// The mismatch takes the recompute branch and rewrites the cache under the real fingerprint.
    #[test]
    #[ignore = "runs the real 7,442-constraint circuit: ~15 s in release, too slow in debug"]
    fn a_tampered_qap_cache_header_forces_a_recompute() {
        let dir = tempfile::tempdir().unwrap();
        let table = dir.path().join("pot.bin");
        let transcript = dir.path().join("transcript.json");
        ceremony_init(&table, &transcript, 16_384).unwrap();
        let fingerprint = read_table(&table).unwrap().fingerprint().unwrap();

        let first = dir.path().join("comp.bin");
        keys_init(&table, &first).unwrap();
        let good = fs::read(first.with_extension("qap")).unwrap();
        assert!(good.len() > 64);
        assert_eq!(std::str::from_utf8(&good[..64]).unwrap(), fingerprint);

        // A second init-keys on a new path, handed the same cache with one header byte flipped.
        let second = dir.path().join("comp2.bin");
        let second_cache = second.with_extension("qap");
        let mut tampered = good.clone();
        tampered[0] = if tampered[0] == b'0' { b'1' } else { b'0' };
        fs::write(&second_cache, &tampered).unwrap();

        let out = keys_init(&table, &second).unwrap();
        assert!(out.ok, "problems: {:?}", out.problems);

        // The recompute branch ran: the cache was rewritten with the table's real fingerprint and
        // the same QAP body (qap_evaluations is deterministic for a given table), and the key was
        // written despite the tampered cache.
        let rewritten = fs::read(&second_cache).unwrap();
        assert_eq!(std::str::from_utf8(&rewritten[..64]).unwrap(), fingerprint);
        assert_eq!(&rewritten[64..], &good[64..]);
        assert!(!fs::read(&second).unwrap().is_empty());
    }

    #[test]
    fn a_tampered_table_is_caught_by_verify() {
        let dir = tempfile::tempdir().unwrap();
        let table = dir.path().join("pot.bin");
        let transcript = dir.path().join("transcript.json");
        ceremony_init(&table, &transcript, 8).unwrap();
        ceremony_contribute(&table, &transcript, "alice", "", 1).unwrap();

        // Flip a byte in the table file: either it fails to parse or the pairing check fails.
        let mut bytes = fs::read(&table).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&table, &bytes).unwrap();
        let checked = ceremony_verify(&table, &transcript);
        assert!(checked.is_err() || !checked.unwrap().ok);
    }

    #[test]
    fn a_table_over_the_power_cap_is_refused_before_anything_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let table = dir.path().join("pot.bin");
        let transcript = dir.path().join("transcript.json");
        let err = ceremony_init(&table, &transcript, MAX_TABLE_POWERS + 1)
            .expect_err("a table over the cap must be refused");
        assert!(err.to_string().contains("power limit"), "{err}");
        assert!(!table.exists(), "a refused init must not create the table");
        assert!(
            !transcript.exists(),
            "a refused init must not create the transcript"
        );
    }
}
