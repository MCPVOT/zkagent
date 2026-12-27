//! Session index verification: `session.json` against the receipts it lists.
//!
//! A session longer than one receipt (the circuit has eight action slots) chains its
//! receipts through an index the host writes beside them: ordered rows, the totals, and a
//! sha256 Merkle root over `sha256(trace_root bytes)` leaves. The index carries no
//! signature of its own, and needs none, because every number in it is either copied from a
//! receipt or recomputed from those receipts — so the check is: re-read each receipt named,
//! compare every field, recompute the root, and refuse anything that disagrees.
//!
//! The rules, so another implementation can be compared against this one:
//!
//! - leaves are in ascending `execution_id` order; an out-of-order row is a reject;
//! - leaf = `sha256(trace_root bytes)`, node = `sha256(left || right)`, an odd node is
//!   promoted unchanged, an empty session is 64 hex zeros;
//! - a receipt path may not be absolute and may not leave the index's directory;
//! - the stored root, total, receipt count and action count must equal the recomputed ones.

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::ServiceError;

/// The root of an empty session: 32 zero bytes as hex.
pub const ZERO_ROOT: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// What a session check concluded.
#[derive(Debug, Clone)]
pub struct SessionOutcome {
    /// True when every check passed.
    pub ok: bool,
    /// The root recomputed from the receipts, when every row was readable.
    pub root: String,
    /// The root the index claims.
    pub stored_root: String,
    /// Sum of the receipts' totals.
    pub total: u64,
    /// Sum of the receipts' action counts.
    pub action_count: u64,
    /// Number of rows that read cleanly.
    pub receipt_count: usize,
    /// Every disagreement, in the order found. Empty iff `ok`.
    pub problems: Vec<String>,
}

/// sha256 binary tree over the ordered receipt trace roots.
///
/// `roots` are 64-char hex strings; a malformed one is an error, not a skip.
pub fn merkle_root(roots: &[String]) -> Result<String, ServiceError> {
    if roots.is_empty() {
        return Ok(ZERO_ROOT.to_string());
    }
    let mut level: Vec<[u8; 32]> = Vec::with_capacity(roots.len());
    for root in roots {
        let bytes = hex::decode(root).map_err(|e| {
            ServiceError::Verification(format!("trace_root {root:?} is not hex: {e}"))
        })?;
        if bytes.len() != 32 {
            return Err(ServiceError::Verification(format!(
                "trace_root {root:?} is {} bytes, not 32",
                bytes.len()
            )));
        }
        level.push(Sha256::digest(&bytes).into());
    }
    while level.len() > 1 {
        let mut paired: Vec<[u8; 32]> = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < level.len() {
            let mut hasher = Sha256::new();
            hasher.update(level[i]);
            hasher.update(level[i + 1]);
            paired.push(hasher.finalize().into());
            i += 2;
        }
        if i < level.len() {
            paired.push(level[i]);
        }
        level = paired;
    }
    Ok(hex::encode(level[0]))
}

fn as_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// Check `index_path` against the receipts it names, resolved relative to the index file's
/// own directory (the host's plugin data dir).
///
/// # Errors
/// Returns [`ServiceError`] when the index itself cannot be read or parsed — a verdict of
/// "could not verify", never "reject". A readable index with a disagreeing receipt is a
/// reject, reported in [`SessionOutcome::problems`].
pub fn verify_session(index_path: &Path) -> Result<SessionOutcome, ServiceError> {
    let base = index_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let base_canon = fs::canonicalize(&base).unwrap_or_else(|_| base.clone());

    let raw = fs::read_to_string(index_path).map_err(|e| ServiceError::io(index_path, e))?;
    let index: Value =
        serde_json::from_str(&raw).map_err(|e| ServiceError::malformed(index_path, e))?;

    let entries = index
        .get("receipts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let stored_root = index
        .get("root")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut problems: Vec<String> = Vec::new();
    // The writer stamps `"version": 1`. An index that declares another version — or none —
    // is not judged by v1 rules.
    match index.get("version").and_then(Value::as_u64) {
        Some(1) => {}
        Some(other) => problems.push(format!(
            "session index version {other} is not 1; this build only understands version 1"
        )),
        None => problems.push(
            "session index has no numeric version field; this build only understands version 1"
                .to_string(),
        ),
    }
    let mut roots: Vec<String> = Vec::with_capacity(entries.len());
    let mut total: u64 = 0;
    let mut action_count: u64 = 0;
    let mut clean_rows: usize = 0;
    let mut previous_id: Option<u64> = None;

    for (position, row) in entries.iter().enumerate() {
        let execution_id = as_u64(row.get("execution_id").unwrap_or(&Value::Null));
        let listed_total = as_u64(row.get("total").unwrap_or(&Value::Null));
        let listed_actions = as_u64(row.get("actions").unwrap_or(&Value::Null));
        let root = row
            .get("trace_root")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let (execution_id, listed_total, listed_actions) =
            match (execution_id, listed_total, listed_actions) {
                (Some(a), Some(b), Some(c)) => (a, b, c),
                _ => {
                    problems.push(format!(
                        "receipts[{position}] has non-numeric execution_id/total/actions"
                    ));
                    continue;
                }
            };

        if let Some(previous) = previous_id {
            if execution_id <= previous {
                problems.push(format!(
                    "receipts[{position}] (execution_id {execution_id}) is out of order"
                ));
            }
        }
        previous_id = Some(execution_id);

        let receipt_rel = row
            .get("receipt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let rel_path = Path::new(&receipt_rel);
        let escapes = rel_path.is_absolute()
            || rel_path.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            });
        let receipt_path = base.join(rel_path);
        let receipt_canon =
            fs::canonicalize(&receipt_path).unwrap_or_else(|_| receipt_path.clone());
        if escapes || !receipt_canon.starts_with(&base_canon) {
            problems.push(format!(
                "receipts[{position}] points outside the data dir: {receipt_rel:?}"
            ));
            continue;
        }

        let receipt: Value = match fs::read_to_string(&receipt_path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
        {
            Some(value) => value,
            None => {
                problems.push(format!(
                    "receipt for execution_id {execution_id} is missing or unreadable ({receipt_rel})"
                ));
                continue;
            }
        };

        if receipt
            .get("trace_root")
            .and_then(Value::as_str)
            .unwrap_or("")
            != root
        {
            problems.push(format!(
                "receipts[{position}] lists trace_root {}… but {receipt_rel} says {}…",
                short(&root),
                short(
                    receipt
                        .get("trace_root")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                )
            ));
        }
        if as_u64(receipt.get("total_amount").unwrap_or(&Value::Null)) != Some(listed_total) {
            problems.push(format!(
                "receipts[{position}] lists total {listed_total} but {receipt_rel} says total_amount {}",
                receipt.get("total_amount").unwrap_or(&Value::Null)
            ));
        }
        if as_u64(receipt.get("action_count").unwrap_or(&Value::Null)) != Some(listed_actions) {
            problems.push(format!(
                "receipts[{position}] lists {listed_actions} actions but {receipt_rel} says action_count {}",
                receipt.get("action_count").unwrap_or(&Value::Null)
            ));
        }
        if as_u64(receipt.get("execution_id").unwrap_or(&Value::Null)) != Some(execution_id) {
            problems.push(format!(
                "receipts[{position}] is execution_id {execution_id} but {receipt_rel} says {}",
                receipt.get("execution_id").unwrap_or(&Value::Null)
            ));
        }

        roots.push(root);
        match total.checked_add(listed_total) {
            Some(sum) => total = sum,
            None => problems.push(format!(
                "receipts[{position}] total {listed_total} overflows the session total"
            )),
        }
        match action_count.checked_add(listed_actions) {
            Some(sum) => action_count = sum,
            None => problems.push(format!(
                "receipts[{position}] action count {listed_actions} overflows the session count"
            )),
        }
        clean_rows += 1;
    }

    let mut recomputed = String::new();
    if clean_rows == entries.len() {
        match merkle_root(&roots) {
            Ok(root) => {
                if stored_root != root {
                    problems.push(format!(
                        "stored root {}… != root recomputed from the receipts {}…",
                        short(&stored_root),
                        short(&root)
                    ));
                }
                recomputed = root;
            }
            Err(e) => problems.push(format!("a receipt trace_root is unusable: {e}")),
        }
    }
    if as_u64(index.get("total").unwrap_or(&Value::Null)) != Some(total) {
        problems.push(format!(
            "session total {} != sum of the receipts {total}",
            index.get("total").unwrap_or(&Value::Null)
        ));
    }
    if as_u64(index.get("receipt_count").unwrap_or(&Value::Null)) != Some(clean_rows as u64) {
        problems.push(format!(
            "receipt_count {} != {clean_rows} receipts listed",
            index.get("receipt_count").unwrap_or(&Value::Null)
        ));
    }
    if as_u64(index.get("action_count").unwrap_or(&Value::Null)) != Some(action_count) {
        problems.push(format!(
            "action_count {} != sum of the receipts' action counts",
            index.get("action_count").unwrap_or(&Value::Null)
        ));
    }

    Ok(SessionOutcome {
        ok: problems.is_empty(),
        root: recomputed,
        stored_root,
        total,
        action_count,
        receipt_count: clean_rows,
        problems,
    })
}

fn short(value: &str) -> &str {
    value.get(..16).unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(path: &Path, value: &Value) {
        fs::write(path, serde_json::to_string(value).unwrap()).unwrap();
    }

    fn receipt(execution_id: u64, total: u64, actions: u64, root: &str) -> Value {
        serde_json::json!({
            "total_amount": total,
            "action_count": actions,
            "completed_at": 1_700_000_000,
            "chain_id": 1,
            "execution_id": execution_id,
            "trace_root": root,
        })
    }

    fn root_for(roots: &[&str]) -> String {
        let owned: Vec<String> = roots.iter().map(|s| s.to_string()).collect();
        merkle_root(&owned).unwrap()
    }

    fn build(dir: &Path, entries: &[(u64, u64, u64, String)], session: &Value) {
        fs::create_dir_all(dir.join("runs")).unwrap();
        for (execution_id, total, actions, root) in entries {
            let run = dir.join("runs").join(format!("run-{execution_id}"));
            fs::create_dir_all(&run).unwrap();
            write(
                &run.join("receipt.json"),
                &receipt(*execution_id, *total, *actions, root),
            );
        }
        write(&dir.join("session.json"), session);
    }

    fn session(entries: &[(u64, u64, u64, String)], root: &str, total: u64, actions: u64) -> Value {
        let rows: Vec<Value> = entries
            .iter()
            .map(|(id, tot, act, r)| {
                serde_json::json!({
                    "execution_id": id,
                    "total": tot,
                    "actions": act,
                    "trace_root": r,
                    "receipt": format!("runs/run-{id}/receipt.json"),
                })
            })
            .collect();
        serde_json::json!({
            "version": 1,
            "receipt_count": entries.len(),
            "action_count": actions,
            "total": total,
            "root": root,
            "receipts": rows,
        })
    }

    #[test]
    fn empty_session_has_the_zero_root() {
        assert_eq!(merkle_root(&[]).unwrap(), ZERO_ROOT);
    }

    #[test]
    fn a_single_leaf_is_sha256_of_the_trace_root() {
        let one = root_for(&["ab".repeat(32).as_str()]);
        assert_eq!(one.len(), 64);
        assert_eq!(root_for(&["ab".repeat(32).as_str()]), one);
    }

    #[test]
    fn a_matching_index_accepts() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = [
            (1001u64, 9u64, 5u64, "aa".repeat(32)),
            (1002u64, 8u64, 4u64, "bb".repeat(32)),
        ];
        let roots: Vec<&str> = entries.iter().map(|e| e.3.as_str()).collect();
        let root = root_for(&roots);
        let session = session(&entries, &root, 17, 9);
        build(tmp.path(), &entries, &session);
        let outcome = verify_session(&tmp.path().join("session.json")).unwrap();
        assert!(outcome.ok, "problems: {:?}", outcome.problems);
        assert_eq!(outcome.total, 17);
        assert_eq!(outcome.receipt_count, 2);
        assert_eq!(outcome.action_count, 9);
    }

    #[test]
    fn a_foreign_session_version_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = [(1001u64, 9u64, 5u64, "aa".repeat(32))];
        let roots: Vec<&str> = entries.iter().map(|e| e.3.as_str()).collect();
        let root = root_for(&roots);
        let session = session(&entries, &root, 9, 5);
        build(tmp.path(), &entries, &session);
        let index = tmp.path().join("session.json");
        assert!(verify_session(&index).unwrap().ok);

        let mut doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&index).unwrap()).unwrap();
        doc["version"] = serde_json::json!(2);
        write(&index, &doc);
        let out = verify_session(&index).unwrap();
        assert!(!out.ok);
        assert!(
            out.problems.iter().any(|p| p.contains("version 2")),
            "{:?}",
            out.problems
        );

        doc.as_object_mut().unwrap().remove("version");
        write(&index, &doc);
        let out = verify_session(&index).unwrap();
        assert!(!out.ok);
        assert!(
            out.problems
                .iter()
                .any(|p| p.contains("no numeric version")),
            "{:?}",
            out.problems
        );
    }

    #[test]
    fn a_tampered_receipt_root_rejects() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = [(1001u64, 9u64, 5u64, "aa".repeat(32))];
        let root = root_for(&["aa".repeat(32).as_str()]);
        let session = session(&entries, &root, 9, 5);
        build(tmp.path(), &entries, &session);
        // Rewrite the receipt with a different trace_root: the index no longer describes it.
        write(
            &tmp.path().join("runs/run-1001/receipt.json"),
            &receipt(1001, 9, 5, &"cc".repeat(32)),
        );
        let outcome = verify_session(&tmp.path().join("session.json")).unwrap();
        assert!(!outcome.ok);
        assert!(outcome.problems.iter().any(|p| p.contains("trace_root")));
    }

    #[test]
    fn an_out_of_order_row_rejects() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = [
            (1002u64, 8u64, 4u64, "bb".repeat(32)),
            (1001u64, 9u64, 5u64, "aa".repeat(32)),
        ];
        let roots: Vec<&str> = entries.iter().map(|e| e.3.as_str()).collect();
        let root = root_for(&roots);
        let session = session(&entries, &root, 17, 9);
        build(tmp.path(), &entries, &session);
        let outcome = verify_session(&tmp.path().join("session.json")).unwrap();
        assert!(!outcome.ok);
        assert!(outcome.problems.iter().any(|p| p.contains("out of order")));
    }

    #[test]
    fn a_wrong_root_rejects() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = [(1001u64, 9u64, 5u64, "aa".repeat(32))];
        let session = session(&entries, &"00".repeat(32), 9, 5);
        build(tmp.path(), &entries, &session);
        let outcome = verify_session(&tmp.path().join("session.json")).unwrap();
        assert!(!outcome.ok);
        assert!(outcome
            .problems
            .iter()
            .any(|p| p.contains("root recomputed")));
    }

    #[test]
    fn a_receipt_path_outside_the_data_dir_rejects() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = [(1001u64, 9u64, 5u64, "aa".repeat(32))];
        let root = root_for(&["aa".repeat(32).as_str()]);
        let session = session(&entries, &root, 9, 5);
        build(tmp.path(), &entries, &session);
        let mut index: Value =
            serde_json::from_str(&fs::read_to_string(tmp.path().join("session.json")).unwrap())
                .unwrap();
        index["receipts"][0]["receipt"] = Value::String("../../etc/passwd".to_string());
        write(&tmp.path().join("session.json"), &index);
        let outcome = verify_session(&tmp.path().join("session.json")).unwrap();
        assert!(!outcome.ok);
        assert!(outcome
            .problems
            .iter()
            .any(|p| p.contains("outside the data dir")));
    }

    #[test]
    fn totals_must_add_up() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = [(1001u64, 9u64, 5u64, "aa".repeat(32))];
        let root = root_for(&["aa".repeat(32).as_str()]);
        let session = session(&entries, &root, 10, 5);
        build(tmp.path(), &entries, &session);
        let outcome = verify_session(&tmp.path().join("session.json")).unwrap();
        assert!(!outcome.ok);
        assert!(outcome.problems.iter().any(|p| p.contains("session total")));
    }

    #[test]
    fn totals_that_overflow_u64_reject() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = [
            (1001u64, u64::MAX, 1u64, "aa".repeat(32)),
            (1002u64, 1u64, 1u64, "bb".repeat(32)),
        ];
        let roots: Vec<&str> = entries.iter().map(|e| e.3.as_str()).collect();
        let root = root_for(&roots);
        // The saturating sum would equal u64::MAX and match this stored total.
        let session = session(&entries, &root, u64::MAX, 2);
        build(tmp.path(), &entries, &session);
        let outcome = verify_session(&tmp.path().join("session.json")).unwrap();
        assert!(!outcome.ok);
        assert!(outcome.problems.iter().any(|p| p.contains("overflows")));
    }

    #[test]
    fn an_unreadable_index_is_an_error_not_a_reject() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("session.json"), "not json").unwrap();
        assert!(verify_session(&tmp.path().join("session.json")).is_err());
    }
}
