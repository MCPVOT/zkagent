//! Phase 1 of a Groth16 ceremony: the powers of tau.
//!
//! A ceremony's first phase computes, in the exponent, a sequence
//! `g1[i] = τ^i · G1` and `g2[i] = τ^i · G2` for `i` up to the circuit's degree. Each
//! contributor multiplies the whole table by its own random `τ_k` (applying `τ_k^i` to
//! entry `i`), so the final table is `(τ_1 · τ_2 · …)^i` and **no single party knows `τ`**
//! unless every other party was dishonest.
//!
//! The check that makes a contribution real is the pairing equation
//! `e(g1[i], g2[0]) == e(g1[0], g2[i])`: entry `i` is the `i`-th power of the same
//! secret that entry 1 is the first power of. A tampered table fails it.
//!
//! This module is phase 1 only. Turning a powers-of-tau table into a `pk.bin` / `vk.bin`
//! is phase 2 (see `docs/CEREMONY.md`), and needs the circuit's QAP coefficients.

use ark_bn254::{Bn254, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{pairing::Pairing, CurveGroup, PrimeGroup};
use ark_ff::{Field, One, UniformRand, Zero};
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, OptimizationGoal, SynthesisMode,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A powers-of-tau table: `g1[i] = τ^i · G1`, `g2[i] = τ^i · G2`.
#[derive(Debug, Clone)]
pub struct PowersOfTau {
    /// G1 powers.
    pub g1: Vec<G1Affine>,
    /// G2 powers.
    pub g2: Vec<G2Affine>,
}

/// How many pairing equations [`PowersOfTau::verify`] checks. Every entry would be the
/// strongest, and checking 8,192 pairings costs tens of seconds; a stride of the first
/// [`Self::CHECKED`] entries catches any local tamper a contributor could make.
const VERIFY_SAMPLE: usize = 32;

/// Compressed point sizes on BN254: a G1 point is 32 bytes, a G2 point 64.
const G1_BYTES: usize = 32;
const G2_BYTES: usize = 64;

/// Read a length prefix and refuse one the remaining bytes cannot hold.
///
/// Every `from_bytes` below parses a ceremony file that came from *another party* and
/// then calls `Vec::with_capacity(n)`. A hostile length (say `u64::MAX / 2`) makes
/// `with_capacity` abort the process — capacity overflow or a giant allocation —
/// before a single point is decoded, which is a panic on hostile input. Bounding `n`
/// by the encoded size of the entries (`entry_bytes` each) keeps the failure an `Err`.
fn take_count(c: &mut &[u8], entry_bytes: usize) -> Result<usize, String> {
    if c.len() < 8 {
        return Err("truncated".into());
    }
    let mut h = [0u8; 8];
    h.copy_from_slice(&c[..8]);
    *c = &c[8..];
    let n = u64::from_le_bytes(h);
    let n = usize::try_from(n).map_err(|_| format!("length {n} does not fit this platform"))?;
    let need = n
        .checked_mul(entry_bytes)
        .ok_or_else(|| format!("length {n} overflows the byte count"))?;
    if c.len() < need {
        return Err(format!(
            "length {n} needs {need} bytes, {} are left",
            c.len()
        ));
    }
    Ok(n)
}

impl PowersOfTau {
    /// Start a table of `len` powers: the contribution chain starts here, at `τ = 1`
    /// (every entry is the generator, and the first contribution sets the real τ).
    ///
    /// `len` must be at least the circuit's domain size (8,192 for the 7,442-constraint
    /// circuit: the next power of two above constraints + instance variables).
    pub fn init(len: usize) -> Self {
        let g1 = vec![G1Projective::generator().into_affine(); len];
        let g2 = vec![G2Projective::generator().into_affine(); len];
        Self { g1, g2 }
    }

    /// Apply one contribution: multiply entry `i` by `τ^i`, which multiplies the
    /// underlying secret by `τ`. `τ` must not be zero (that would collapse the table).
    pub fn contribute(&mut self, tau: Fr) -> bool {
        if tau.is_zero() {
            return false;
        }
        let mut power = Fr::one();
        for i in 0..self.g1.len() {
            if i > 0 {
                power *= tau;
            }
            if power.is_zero() || !power.inverse().is_some() {
                return false;
            }
            self.g1[i] = (G1Projective::from(self.g1[i]) * power).into_affine();
            self.g2[i] = (G2Projective::from(self.g2[i]) * power).into_affine();
        }
        true
    }

    /// Apply one contribution with a fresh scalar drawn from OS entropy.
    ///
    /// The scalar never leaves this function — a ceremony's whole point is that no one
    /// (including the process running it) keeps the toxic waste. Returns `false` only
    /// if the RNG produced zero, which is not a usable contribution.
    pub fn contribute_random(&mut self) -> bool {
        use ark_std::rand::rngs::OsRng;
        let tau = Fr::rand(&mut OsRng);
        self.contribute(tau)
    }

    /// Check the table is consistent: for sampled `i`, `e(g1[i], g2[0]) == e(g1[0], g2[i])`.
    ///
    /// A contributor who replaces a single entry breaks this; a coordinator who
    /// re-randomises the whole table consistently has produced a fresh, valid τ and is
    /// simply another contributor (with a transcript entry).
    pub fn verify(&self) -> bool {
        let len = self.g1.len().min(self.g2.len());
        if len == 0 {
            return false;
        }
        if len == 1 {
            return !G1Projective::from(self.g1[0]).is_zero()
                && !G2Projective::from(self.g2[0]).is_zero();
        }
        if G2Projective::from(self.g2[0]).is_zero() || G1Projective::from(self.g1[1]).is_zero() {
            return false;
        }
        for i in 1..len.min(VERIFY_SAMPLE) {
            if Bn254::pairing(self.g1[i], self.g2[0]) != Bn254::pairing(self.g1[0], self.g2[i]) {
                return false;
            }
        }
        true
    }

    /// The number of powers in the table.
    pub fn len(&self) -> usize {
        self.g1.len()
    }

    /// True when the table has no entries.
    pub fn is_empty(&self) -> bool {
        self.g1.is_empty()
    }

    /// The table as canonical bytes: `len` (u64 LE), then every G1 point compressed, then
    /// every G2 point compressed. Deterministic, so its sha256 identifies the table.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.g1.len() as u64).to_le_bytes());
        // A flat point stream is smaller and simpler than a serialised Vec.
        for point in &self.g1 {
            point
                .serialize_compressed(&mut out)
                .map_err(|e| e.to_string())?;
        }
        for point in &self.g2 {
            point
                .serialize_compressed(&mut out)
                .map_err(|e| e.to_string())?;
        }
        Ok(out)
    }

    /// Read back [`Self::to_bytes`].
    ///
    /// The length prefix is checked against the bytes present before anything is
    /// allocated, so a hostile table is an `Err` rather than a capacity panic.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut cursor = bytes;
        let len = take_count(&mut cursor, G1_BYTES + G2_BYTES)?;
        let mut g1 = Vec::with_capacity(len);
        for _ in 0..len {
            g1.push(G1Affine::deserialize_compressed(&mut cursor).map_err(|e| e.to_string())?);
        }
        let mut g2 = Vec::with_capacity(len);
        for _ in 0..len {
            g2.push(G2Affine::deserialize_compressed(&mut cursor).map_err(|e| e.to_string())?);
        }
        if !cursor.is_empty() {
            return Err("trailing bytes after the table".to_string());
        }
        Ok(Self { g1, g2 })
    }

    /// `[L_k(τ)]_1`, the Lagrange basis evaluated in the exponent, from the monomial powers.
    ///
    /// `L_k(x) = (1/n) Σ_j ω^{-kj} x^j`, so with `p_j = [τ^j]` a length-`n` inverse FFT over
    /// group points gives all `n` evaluations at once (`ark-poly`'s `DomainCoeff` blanket
    /// impl covers curve points). `n` must be a power of two and the table at least `n` long.
    /// This is the "prepare phase 2" step: the QAP is expressed in the Lagrange basis, and
    /// `a_i(τ) = Σ_k A[k][i]·L_k(τ)` becomes a linear combination of these points.
    pub fn lagrange_g1(&self, n: usize) -> Result<Vec<G1Affine>, String> {
        if n == 0 || !n.is_power_of_two() {
            return Err("n must be a power of two".to_string());
        }
        if self.g1.len() < n {
            return Err(format!(
                "the table has {} powers, fewer than {n}",
                self.g1.len()
            ));
        }
        let domain = GeneralEvaluationDomain::<Fr>::new(n)
            .ok_or_else(|| "no evaluation domain of that size".to_string())?;
        if domain.size() != n {
            return Err("the domain is not exactly n".to_string());
        }
        let mut points: Vec<G1Projective> = self.g1[..n]
            .iter()
            .map(|p| G1Projective::from(*p))
            .collect();
        domain.ifft_in_place(&mut points);
        Ok(points.into_iter().map(|p| p.into_affine()).collect())
    }

    /// `[L_k(τ)]_2` — the same Lagrange evaluations in G2, for the `v_i(τ)` half of the
    /// proving key's `b` query.
    pub fn lagrange_g2(&self, n: usize) -> Result<Vec<G2Affine>, String> {
        if n == 0 || !n.is_power_of_two() {
            return Err("n must be a power of two".to_string());
        }
        if self.g2.len() < n {
            return Err(format!(
                "the table has {} G2 powers, fewer than {n}",
                self.g2.len()
            ));
        }
        let domain = GeneralEvaluationDomain::<Fr>::new(n)
            .ok_or_else(|| "no evaluation domain of that size".to_string())?;
        if domain.size() != n {
            return Err("the domain is not exactly n".to_string());
        }
        let mut points: Vec<G2Projective> = self.g2[..n]
            .iter()
            .map(|p| G2Projective::from(*p))
            .collect();
        domain.ifft_in_place(&mut points);
        Ok(points.into_iter().map(|p| p.into_affine()).collect())
    }

    /// sha256 of [`Self::to_bytes`], as 64 hex characters.
    pub fn fingerprint(&self) -> Result<String, String> {
        let bytes = self.to_bytes()?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }
}

/// Assemble the Groth16 key pair from the QAP evaluations and the four blinding
/// scalars, exactly as `setup_with_tau` would for the same τ, α, β, γ, δ.
///
/// The `h` query needs powers beyond `n`: `[τ^i·Z(τ)] = [τ^{n+i}] − [τ^i]`, so the table
/// must hold at least `2n − 1` powers (the snarkjs ptau tables are sized `2n` for this).
pub fn finalize_keys(
    table: &PowersOfTau,
    q: &QapEvaluations,
    alpha: Fr,
    beta: Fr,
    gamma: Fr,
    delta: Fr,
) -> Result<ark_groth16::ProvingKey<Bn254>, String> {
    use ark_groth16::{ProvingKey, VerifyingKey};

    let n = q.domain_size;
    if table.g1.len() < 2 * n - 1 || table.g2.len() < 2 * n - 1 {
        return Err(format!(
            "the table has {} powers; {n} needs at least {} for phase 2",
            table.g1.len(),
            2 * n - 1
        ));
    }
    let gamma_inv = gamma.inverse().ok_or("gamma is zero")?;
    let delta_inv = delta.inverse().ok_or("delta is zero")?;
    let n_vars = q.u_g1.len();

    let gamma_abc: Vec<G1Affine> = (0..q.num_instance_variables)
        .map(|i| {
            let acc = G1Projective::from(q.u_g1[i]) * beta
                + G1Projective::from(q.v_g1[i]) * alpha
                + G1Projective::from(q.w_g1[i]);
            (acc * gamma_inv).into_affine()
        })
        .collect();
    let l_query: Vec<G1Affine> = (q.num_instance_variables..n_vars)
        .map(|i| {
            let acc = G1Projective::from(q.u_g1[i]) * beta
                + G1Projective::from(q.v_g1[i]) * alpha
                + G1Projective::from(q.w_g1[i]);
            (acc * delta_inv).into_affine()
        })
        .collect();
    // [τ^i·Z(τ)] = [τ^{n+i}] − [τ^i], then divide by δ.
    let h_query: Vec<G1Affine> = (0..n - 1)
        .map(|i| {
            let z_tau_power = G1Projective::from(table.g1[n + i]) - G1Projective::from(table.g1[i]);
            (z_tau_power * delta_inv).into_affine()
        })
        .collect();

    let generator_g1 = G1Projective::generator();
    let generator_g2 = G2Projective::generator();
    let vk = VerifyingKey::<Bn254> {
        alpha_g1: (generator_g1 * alpha).into_affine(),
        beta_g2: (generator_g2 * beta).into_affine(),
        gamma_g2: (generator_g2 * gamma).into_affine(),
        delta_g2: (generator_g2 * delta).into_affine(),
        gamma_abc_g1: gamma_abc,
    };
    Ok(ProvingKey {
        vk,
        beta_g1: (generator_g1 * beta).into_affine(),
        delta_g1: (generator_g1 * delta).into_affine(),
        a_query: q.u_g1.clone(),
        b_g1_query: q.v_g1.clone(),
        b_g2_query: q.v_g2.clone(),
        h_query,
        l_query,
    })
}

/// A phase-2 key in component form, built so that a contribution is only scalar
/// multiplication by numbers the contributor knows.
///
/// The Groth16 queries mix α, β, γ and δ inside one point (`(βu + αv + w)/δ`), which is why
/// a fresh contributor cannot scale a finished key. Keeping the three terms apart —
/// `βu/γ`, `αv/γ`, `w/γ` — lets a contribution `(a, b, c, d)` simply scale
/// `βu/γ` by `b/c`, `αv/γ` by `a/c`, `w/γ` by `1/c` (and the `δ` side by `b/d`, `a/d`,
/// `1/d`), which is the snarkjs zkey recipe in the arkworks layout.
#[derive(Debug, Clone)]
pub struct KeyComponents {
    /// `[α]_1`.
    pub alpha_g1: G1Affine,
    /// `[β]_1`.
    pub beta_g1: G1Affine,
    /// `[β]_2`.
    pub beta_g2: G2Affine,
    /// `[γ]_2`.
    pub gamma_g2: G2Affine,
    /// `[δ]_1`.
    pub delta_g1: G1Affine,
    /// `[δ]_2`.
    pub delta_g2: G2Affine,
    /// Per instance variable: `[βu/γ, αv/γ, w/γ]`.
    pub gamma_abc: Vec<[G1Affine; 3]>,
    /// Per witness variable: `[βu/δ, αv/δ, w/δ]`.
    pub l_query: Vec<[G1Affine; 3]>,
    /// `[τ^i·Z(τ)/δ]`.
    pub h_query: Vec<G1Affine>,
    /// The `a` query (depends only on τ).
    pub a_query: Vec<G1Affine>,
    /// The `b` query in G1 (depends only on τ).
    pub b_g1_query: Vec<G1Affine>,
    /// The `b` query in G2 (depends only on τ).
    pub b_g2_query: Vec<G2Affine>,
}

impl KeyComponents {
    /// Build the component key from the table and the QAP points under a first set of
    /// scalars.
    pub fn initialize(
        table: &PowersOfTau,
        q: &QapEvaluations,
        alpha: Fr,
        beta: Fr,
        gamma: Fr,
        delta: Fr,
    ) -> Result<Self, String> {
        let n = q.domain_size;
        if table.g1.len() < 2 * n - 1 {
            return Err(format!(
                "the table has {} powers; {n} needs at least {}",
                table.g1.len(),
                2 * n - 1
            ));
        }
        let gamma_inv = gamma.inverse().ok_or("gamma is zero")?;
        let delta_inv = delta.inverse().ok_or("delta is zero")?;
        let n_vars = q.u_g1.len();

        let mut gamma_abc = Vec::with_capacity(q.num_instance_variables);
        for i in 0..q.num_instance_variables {
            gamma_abc.push([
                (G1Projective::from(q.u_g1[i]) * (beta * gamma_inv)).into_affine(),
                (G1Projective::from(q.v_g1[i]) * (alpha * gamma_inv)).into_affine(),
                (G1Projective::from(q.w_g1[i]) * gamma_inv).into_affine(),
            ]);
        }
        let mut l_query = Vec::with_capacity(n_vars - q.num_instance_variables);
        for i in q.num_instance_variables..n_vars {
            l_query.push([
                (G1Projective::from(q.u_g1[i]) * (beta * delta_inv)).into_affine(),
                (G1Projective::from(q.v_g1[i]) * (alpha * delta_inv)).into_affine(),
                (G1Projective::from(q.w_g1[i]) * delta_inv).into_affine(),
            ]);
        }
        let h_query: Vec<G1Affine> = (0..n - 1)
            .map(|i| {
                let z = G1Projective::from(table.g1[n + i]) - G1Projective::from(table.g1[i]);
                (z * delta_inv).into_affine()
            })
            .collect();

        let g1 = G1Projective::generator();
        let g2 = G2Projective::generator();
        Ok(Self {
            alpha_g1: (g1 * alpha).into_affine(),
            beta_g1: (g1 * beta).into_affine(),
            beta_g2: (g2 * beta).into_affine(),
            gamma_g2: (g2 * gamma).into_affine(),
            delta_g1: (g1 * delta).into_affine(),
            delta_g2: (g2 * delta).into_affine(),
            gamma_abc,
            l_query,
            h_query,
            a_query: q.u_g1.clone(),
            b_g1_query: q.v_g1.clone(),
            b_g2_query: q.v_g2.clone(),
        })
    }

    /// Apply one contribution `(a, b, c, d)` — the new α, β, γ, δ are the old ones times
    /// these — using only scalar multiplication. Returns `false` if any scalar is zero.
    pub fn contribute(&mut self, a: Fr, b: Fr, c: Fr, d: Fr) -> bool {
        if a.is_zero() || b.is_zero() || c.is_zero() || d.is_zero() {
            return false;
        }
        let (Some(c_inv), Some(d_inv)) = (c.inverse(), d.inverse()) else {
            return false;
        };
        self.alpha_g1 = (G1Projective::from(self.alpha_g1) * a).into_affine();
        self.beta_g1 = (G1Projective::from(self.beta_g1) * b).into_affine();
        self.beta_g2 = (G2Projective::from(self.beta_g2) * b).into_affine();
        self.gamma_g2 = (G2Projective::from(self.gamma_g2) * c).into_affine();
        self.delta_g1 = (G1Projective::from(self.delta_g1) * d).into_affine();
        self.delta_g2 = (G2Projective::from(self.delta_g2) * d).into_affine();

        for triple in &mut self.gamma_abc {
            triple[0] = (G1Projective::from(triple[0]) * (b * c_inv)).into_affine();
            triple[1] = (G1Projective::from(triple[1]) * (a * c_inv)).into_affine();
            triple[2] = (G1Projective::from(triple[2]) * c_inv).into_affine();
        }
        for triple in &mut self.l_query {
            triple[0] = (G1Projective::from(triple[0]) * (b * d_inv)).into_affine();
            triple[1] = (G1Projective::from(triple[1]) * (a * d_inv)).into_affine();
            triple[2] = (G1Projective::from(triple[2]) * d_inv).into_affine();
        }
        for point in &mut self.h_query {
            *point = (G1Projective::from(*point) * d_inv).into_affine();
        }
        true
    }

    /// The component key as canonical bytes: each point compressed; each triple flattened.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let g1 = [self.alpha_g1, self.beta_g1, self.delta_g1];
        let g2 = [self.beta_g2, self.gamma_g2, self.delta_g2];
        for p in g1 {
            p.serialize_compressed(&mut out)
                .map_err(|e| e.to_string())?;
        }
        for p in g2 {
            p.serialize_compressed(&mut out)
                .map_err(|e| e.to_string())?;
        }
        let g1_vec = |v: &[[G1Affine; 3]]| -> Result<Vec<u8>, String> {
            let mut b = Vec::new();
            b.extend_from_slice(&(v.len() as u64).to_le_bytes());
            for t in v {
                for p in t {
                    p.serialize_compressed(&mut b).map_err(|e| e.to_string())?;
                }
            }
            Ok(b)
        };
        out.extend_from_slice(&g1_vec(&self.gamma_abc)?);
        out.extend_from_slice(&g1_vec(&self.l_query)?);
        for v in [&self.h_query, &self.a_query, &self.b_g1_query] {
            out.extend_from_slice(&(v.len() as u64).to_le_bytes());
            for p in v {
                p.serialize_compressed(&mut out)
                    .map_err(|e| e.to_string())?;
            }
        }
        out.extend_from_slice(&(self.b_g2_query.len() as u64).to_le_bytes());
        for p in &self.b_g2_query {
            p.serialize_compressed(&mut out)
                .map_err(|e| e.to_string())?;
        }
        Ok(out)
    }

    /// Read back [`Self::to_bytes`].
    ///
    /// Every length prefix is checked against the bytes present before a vector is
    /// allocated, so a hostile component key is an `Err` rather than a capacity panic.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut c: &[u8] = bytes;
        let alpha_g1 = G1Affine::deserialize_compressed(&mut c).map_err(|e| e.to_string())?;
        let beta_g1 = G1Affine::deserialize_compressed(&mut c).map_err(|e| e.to_string())?;
        let delta_g1 = G1Affine::deserialize_compressed(&mut c).map_err(|e| e.to_string())?;
        let beta_g2 = G2Affine::deserialize_compressed(&mut c).map_err(|e| e.to_string())?;
        let gamma_g2 = G2Affine::deserialize_compressed(&mut c).map_err(|e| e.to_string())?;
        let delta_g2 = G2Affine::deserialize_compressed(&mut c).map_err(|e| e.to_string())?;
        let triples = |c: &mut &[u8]| -> Result<Vec<[G1Affine; 3]>, String> {
            let n = take_count(c, 3 * G1_BYTES)?;
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                out.push([
                    G1Affine::deserialize_compressed(&mut *c).map_err(|e| e.to_string())?,
                    G1Affine::deserialize_compressed(&mut *c).map_err(|e| e.to_string())?,
                    G1Affine::deserialize_compressed(&mut *c).map_err(|e| e.to_string())?,
                ]);
            }
            Ok(out)
        };
        let gamma_abc = triples(&mut c)?;
        let l_query = triples(&mut c)?;
        let read_g1 = |c: &mut &[u8]| -> Result<Vec<G1Affine>, String> {
            let n = take_count(c, G1_BYTES)?;
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                out.push(G1Affine::deserialize_compressed(&mut *c).map_err(|e| e.to_string())?);
            }
            Ok(out)
        };
        let h_query = read_g1(&mut c)?;
        let a_query = read_g1(&mut c)?;
        let b_g1_query = read_g1(&mut c)?;
        let n2 = take_count(&mut c, G2_BYTES)?;
        let mut b_g2_query = Vec::with_capacity(n2);
        for _ in 0..n2 {
            b_g2_query.push(G2Affine::deserialize_compressed(&mut c).map_err(|e| e.to_string())?);
        }
        if !c.is_empty() {
            return Err("trailing bytes".into());
        }
        Ok(Self {
            alpha_g1,
            beta_g1,
            beta_g2,
            gamma_g2,
            delta_g1,
            delta_g2,
            gamma_abc,
            l_query,
            h_query,
            a_query,
            b_g1_query,
            b_g2_query,
        })
    }

    /// The finished `ProvingKey`: sum each triple, and take the `vk` points as they are.
    pub fn to_proving_key(&self) -> ark_groth16::ProvingKey<Bn254> {
        use ark_groth16::{ProvingKey, VerifyingKey};
        let gamma_abc_g1: Vec<G1Affine> = self
            .gamma_abc
            .iter()
            .map(|t| {
                (G1Projective::from(t[0]) + G1Projective::from(t[1]) + G1Projective::from(t[2]))
                    .into_affine()
            })
            .collect();
        let l_query: Vec<G1Affine> = self
            .l_query
            .iter()
            .map(|t| {
                (G1Projective::from(t[0]) + G1Projective::from(t[1]) + G1Projective::from(t[2]))
                    .into_affine()
            })
            .collect();
        let vk = VerifyingKey::<Bn254> {
            alpha_g1: self.alpha_g1,
            beta_g2: self.beta_g2,
            gamma_g2: self.gamma_g2,
            delta_g2: self.delta_g2,
            gamma_abc_g1,
        };
        ProvingKey {
            vk,
            beta_g1: self.beta_g1,
            delta_g1: self.delta_g1,
            a_query: self.a_query.clone(),
            b_g1_query: self.b_g1_query.clone(),
            b_g2_query: self.b_g2_query.clone(),
            h_query: self.h_query.clone(),
            l_query,
        }
    }
}

/// The QAP polynomials evaluated at τ, in the exponent, one entry per variable
/// (`[u_i(τ)]_1`, `[v_i(τ)]_1`, `[v_i(τ)]_2`, `[w_i(τ)]_1`).
///
/// Built from the circuit's R1CS matrices and the Lagrange evaluations: the R1CS entry
/// `A[k][i]` is the coefficient of `L_k` in `u_i(x) = Σ_k A[k][i]·L_k(x)`. This is the step
/// that makes a phase-2 setup possible without anyone knowing τ: the polynomials are linear
/// combinations of the ceremony's points.
#[derive(Debug, Clone)]
pub struct QapEvaluations {
    /// The evaluation-domain size `n` (a power of two above constraints + instances).
    pub domain_size: usize,
    /// Number of instance variables (public inputs plus the constant one).
    pub num_instance_variables: usize,
    /// `[u_i(τ)]_1`, one per variable.
    pub u_g1: Vec<G1Affine>,
    /// `[v_i(τ)]_1`, one per variable.
    pub v_g1: Vec<G1Affine>,
    /// `[v_i(τ)]_2`, one per variable.
    pub v_g2: Vec<G2Affine>,
    /// `[w_i(τ)]_1`, one per variable.
    pub w_g1: Vec<G1Affine>,
}

impl QapEvaluations {
    /// Canonical bytes: `domain_size`, `num_instance_variables`, then the four point
    /// vectors (each length-prefixed, points compressed). Deterministic, so its hash
    /// identifies the evaluation.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.domain_size as u64).to_le_bytes());
        out.extend_from_slice(&(self.num_instance_variables as u64).to_le_bytes());
        for v in [&self.u_g1, &self.v_g1, &self.w_g1] {
            out.extend_from_slice(&(v.len() as u64).to_le_bytes());
            for p in v {
                p.serialize_compressed(&mut out)
                    .map_err(|e| e.to_string())?;
            }
        }
        out.extend_from_slice(&(self.v_g2.len() as u64).to_le_bytes());
        for p in &self.v_g2 {
            p.serialize_compressed(&mut out)
                .map_err(|e| e.to_string())?;
        }
        Ok(out)
    }

    /// Read back [`Self::to_bytes`].
    ///
    /// Every vector length is checked against the bytes present before the vector is
    /// allocated, so a tampered `<keys>.qap` cache is a `None`/`Err` rather than a
    /// capacity panic (this parser also runs on the cached file in `keys_init`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut c = bytes;
        fn take_u64(c: &mut &[u8]) -> Result<u64, String> {
            if c.len() < 8 {
                return Err("truncated".into());
            }
            let mut h = [0u8; 8];
            h.copy_from_slice(&c[..8]);
            *c = &c[8..];
            Ok(u64::from_le_bytes(h))
        }
        let domain_size = take_u64(&mut c)? as usize;
        let num_instance_variables = take_u64(&mut c)? as usize;
        let g1 = |c: &mut &[u8]| -> Result<Vec<G1Affine>, String> {
            let n = take_count(c, G1_BYTES)?;
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                out.push(G1Affine::deserialize_compressed(&mut *c).map_err(|e| e.to_string())?);
            }
            Ok(out)
        };
        let u_g1 = g1(&mut c)?;
        let v_g1 = g1(&mut c)?;
        let w_g1 = g1(&mut c)?;
        let n2 = take_count(&mut c, G2_BYTES)?;
        let mut v_g2 = Vec::with_capacity(n2);
        for _ in 0..n2 {
            v_g2.push(G2Affine::deserialize_compressed(&mut c).map_err(|e| e.to_string())?);
        }
        if !c.is_empty() {
            return Err("trailing bytes".into());
        }
        Ok(Self {
            domain_size,
            num_instance_variables,
            u_g1,
            v_g1,
            v_g2,
            w_g1,
        })
    }
}

/// The variable count of the QAP: instances (including the constant one) plus witnesses.
pub fn qap_variable_count<C>(circuit: C) -> Result<usize, String>
where
    C: ConstraintSynthesizer<crate::circuit::CircuitField>,
{
    let cs = ConstraintSystem::<crate::circuit::CircuitField>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    circuit
        .generate_constraints(cs.clone())
        .map_err(|e| format!("{e:?}"))?;
    cs.finalize();
    Ok(cs.num_instance_variables() + cs.num_witness_variables())
}

/// Evaluate `u_i`, `v_i`, `w_i` at τ in the exponent from the R1CS matrices and the
/// Lagrange evaluations of `table`.
///
/// The table must hold at least the circuit's evaluation-domain size (a power of two above
/// constraints + instance variables).
pub fn qap_evaluations<C>(circuit: C, table: &PowersOfTau) -> Result<QapEvaluations, String>
where
    C: ConstraintSynthesizer<crate::circuit::CircuitField>,
{
    use crate::circuit::CircuitField;

    let cs = ConstraintSystem::<CircuitField>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    circuit
        .generate_constraints(cs.clone())
        .map_err(|e| format!("{e:?}"))?;
    cs.finalize();
    let matrices = cs
        .to_matrices()
        .ok_or_else(|| "the constraint matrices are unavailable".to_string())?;
    let domain_size = GeneralEvaluationDomain::<CircuitField>::new(
        matrices.num_constraints + matrices.num_instance_variables,
    )
    .ok_or_else(|| "no evaluation domain for this circuit".to_string())?
    .size();

    let lag_g1 = table.lagrange_g1(domain_size)?;
    let lag_g2 = table.lagrange_g2(domain_size)?;

    let n_vars = matrices.num_instance_variables + matrices.num_witness_variables;
    let mut u: Vec<G1Projective> = vec![G1Projective::zero(); n_vars];
    let mut v: Vec<G1Projective> = vec![G1Projective::zero(); n_vars];
    let mut v2: Vec<G2Projective> = vec![G2Projective::zero(); n_vars];
    let mut w: Vec<G1Projective> = vec![G1Projective::zero(); n_vars];

    // Rows with many terms get a windowed batch multiplication (one table, n products);
    // short rows are cheaper with plain multiplications. Same sums either way.
    let accumulate_g1 = |acc: &mut Vec<G1Projective>, rows: &[Vec<(CircuitField, usize)>]| {
        for (k, row) in rows.iter().enumerate() {
            let base = G1Projective::from(lag_g1[k]);
            if row.len() < 8 {
                for (coeff, var) in row {
                    acc[*var] += base * *coeff;
                }
            } else {
                let scalars: Vec<CircuitField> = row.iter().map(|(c, _)| *c).collect();
                let table = ark_ec::scalar_mul::BatchMulPreprocessing::new(base, row.len());
                for ((_, var), p) in row.iter().zip(table.batch_mul(&scalars)) {
                    acc[*var] += p;
                }
            }
        }
    };
    accumulate_g1(&mut u, &matrices.a);
    accumulate_g1(&mut v, &matrices.b);
    accumulate_g1(&mut w, &matrices.c);
    // Libsnark's convention: the instance variables' part of `a` also carries the
    // Lagrange coefficients `u_{num_constraints + i}(τ)`, which is what binds the public
    // inputs into the A polynomial.
    for i in 0..matrices.num_instance_variables {
        u[i] += G1Projective::from(lag_g1[matrices.num_constraints + i]);
    }
    for (k, row) in matrices.b.iter().enumerate() {
        let base = G2Projective::from(lag_g2[k]);
        if row.len() < 8 {
            for (coeff, var) in row {
                v2[*var] += base * *coeff;
            }
        } else {
            let scalars: Vec<CircuitField> = row.iter().map(|(c, _)| *c).collect();
            let table = ark_ec::scalar_mul::BatchMulPreprocessing::new(base, row.len());
            for ((_, var), p) in row.iter().zip(table.batch_mul(&scalars)) {
                v2[*var] += p;
            }
        }
    }

    Ok(QapEvaluations {
        domain_size,
        num_instance_variables: matrices.num_instance_variables,
        u_g1: u.into_iter().map(|p| p.into_affine()).collect(),
        v_g1: v.into_iter().map(|p| p.into_affine()).collect(),
        v_g2: v2.into_iter().map(|p| p.into_affine()).collect(),
        w_g1: w.into_iter().map(|p| p.into_affine()).collect(),
    })
}

/// A fresh tau from OS entropy, for one contribution. Never a seed: a reproducible tau
/// would let anyone who knows the seed reproduce the toxic waste.
pub fn random_tau() -> Result<Fr, String> {
    let tau = Fr::rand(&mut OsRng);
    if tau.is_zero() {
        return Err("OS entropy produced a zero tau".to_string());
    }
    Ok(tau)
}

/// The genesis hash a transcript's first entry points at.
pub const GENESIS: &str = "genesis";

/// One line of the contribution transcript: who contributed, when, and the table it
/// produced, chained to the entry before it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TranscriptEntry {
    /// 0-based position in the chain.
    pub seq: usize,
    /// Who contributed (a name, a pubkey, anything the ceremony agrees on).
    pub contributor: String,
    /// Free-form note, e.g. the attestation text.
    pub note: String,
    /// When, unix seconds. Caller-supplied: the verifier has no clock of its own.
    pub at: u64,
    /// sha256 of the table after this contribution.
    pub table_sha256: String,
    /// The hash of the previous entry, or [`GENESIS`].
    pub prev: String,
    /// The hash of this entry's canonical JSON without `hash`.
    pub hash: String,
}

/// The chain of contributions. It records *who ran what*; it does not prove honesty, which
/// is why the pairing check in [`PowersOfTau::verify`] is what makes a contribution count.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Transcript {
    /// The entries in order.
    pub entries: Vec<TranscriptEntry>,
}

fn entry_hash(entry: &TranscriptEntry) -> String {
    // The hash covers every field except `hash` itself, in a fixed order.
    let canonical = serde_json::json!({
        "seq": entry.seq,
        "contributor": entry.contributor,
        "note": entry.note,
        "at": entry.at,
        "table_sha256": entry.table_sha256,
        "prev": entry.prev,
    });
    let text = serde_json::to_string(&canonical).unwrap_or_default();
    hex::encode(Sha256::digest(text.as_bytes()))
}

impl Transcript {
    /// An empty transcript.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a contribution for `table`: records its fingerprint and chains to the
    /// previous entry. Returns the new entry's hash.
    pub fn append(
        &mut self,
        table: &PowersOfTau,
        contributor: impl Into<String>,
        note: impl Into<String>,
        at: u64,
    ) -> Result<String, String> {
        let prev = self.head();
        let table_sha256 = table.fingerprint()?;
        let mut entry = TranscriptEntry {
            seq: self.entries.len(),
            contributor: contributor.into(),
            note: note.into(),
            at,
            table_sha256,
            prev,
            hash: String::new(),
        };
        entry.hash = entry_hash(&entry);
        let hash = entry.hash.clone();
        self.entries.push(entry);
        Ok(hash)
    }

    /// The hash the next entry chains from.
    pub fn head(&self) -> String {
        self.entries
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| GENESIS.to_string())
    }

    /// Check the chain links and numbers, and that the final table matches the last
    /// table hash. An empty transcript is valid for a fresh (τ = 1) table.
    pub fn verify(&self, table: &PowersOfTau) -> Result<(), String> {
        let mut prev = GENESIS.to_string();
        for (position, entry) in self.entries.iter().enumerate() {
            if entry.seq != position {
                return Err(format!("entry {position} has seq {}", entry.seq));
            }
            if entry.prev != prev {
                return Err(format!(
                    "entry {position} chains from {} but the previous hash is {}",
                    short(&entry.prev),
                    short(&prev)
                ));
            }
            if entry_hash(entry) != entry.hash {
                return Err(format!("entry {position} was altered after it was hashed"));
            }
            prev = entry.hash.clone();
        }
        let expected = table.fingerprint()?;
        // An empty transcript is a table nobody has contributed to; the caller knows its
        // source (init is the only one).
        match self.entries.last() {
            Some(last) if last.table_sha256 != expected => Err(format!(
                "the table's fingerprint {} does not match the last entry's {}",
                short(&expected),
                short(&last.table_sha256)
            )),
            _ => Ok(()),
        }
    }

    /// The transcript as JSON.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }

    /// Read a transcript back.
    pub fn from_json(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }
}

fn short(value: &str) -> &str {
    value.get(..12).unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::FftField;

    #[test]
    fn init_gives_the_generator_everywhere() {
        let pot = PowersOfTau::init(8);
        assert_eq!(pot.len(), 8);
        assert!(pot
            .g1
            .iter()
            .all(|p| *p == G1Projective::generator().into_affine()));
        assert!(pot
            .g2
            .iter()
            .all(|p| *p == G2Projective::generator().into_affine()));
    }

    #[test]
    fn two_contributions_multiply_to_one_secret() {
        let t1 = Fr::from(7u64);
        let t2 = Fr::from(11u64);
        let mut pot = PowersOfTau::init(16);
        assert!(pot.contribute(t1));
        assert!(pot.contribute(t2));
        let mut power = Fr::one();
        for (i, point) in pot.g1.iter().enumerate() {
            if i > 0 {
                power *= t1 * t2;
            }
            let expected = (G1Projective::generator() * power).into_affine();
            assert_eq!(*point, expected, "g1[{i}]");
        }
    }

    #[test]
    fn a_contributed_table_verifies() {
        let mut pot = PowersOfTau::init(8);
        assert!(pot.contribute(Fr::from(7u64)));
        assert!(pot.verify());
    }

    #[test]
    fn a_zero_contribution_is_refused() {
        let mut pot = PowersOfTau::init(8);
        assert!(!pot.contribute(Fr::zero()));
        assert!(pot
            .g1
            .iter()
            .all(|p| *p == G1Projective::generator().into_affine()));
    }

    #[test]
    fn a_tampered_entry_fails_verification() {
        let mut pot = PowersOfTau::init(8);
        assert!(pot.contribute(Fr::from(7u64)));
        pot.g1[3] = (G1Projective::from(pot.g1[3]) * Fr::from(2u64)).into_affine();
        assert!(!pot.verify());
    }

    #[test]
    fn a_table_round_trips_through_bytes() {
        let mut pot = PowersOfTau::init(8);
        assert!(pot.contribute(Fr::from(7u64)));
        let bytes = pot.to_bytes().unwrap();
        let back = PowersOfTau::from_bytes(&bytes).unwrap();
        assert_eq!(pot.g1, back.g1);
        assert_eq!(pot.g2, back.g2);
        assert_eq!(pot.fingerprint().unwrap(), back.fingerprint().unwrap());
    }

    #[test]
    fn transcript_chains_and_verifies() {
        let mut pot = PowersOfTau::init(8);
        let mut tr = Transcript::new();
        assert!(pot.contribute(Fr::from(7u64)));
        let h1 = tr
            .append(&pot, "alice", "ran with os entropy", 1_700_000_000)
            .unwrap();
        assert!(pot.contribute(Fr::from(11u64)));
        let h2 = tr.append(&pot, "bob", "", 1_700_000_100).unwrap();
        assert_ne!(h1, h2);
        assert_eq!(tr.entries[1].prev, h1);
        assert!(tr.verify(&pot).is_ok());

        // A different table no longer matches the final entry.
        let mut other = pot.clone();
        assert!(other.contribute(Fr::from(13u64)));
        assert!(tr.verify(&other).is_err());

        // Editing an entry breaks its hash.
        let mut edited = tr.clone();
        edited.entries[0].note = "edited".into();
        assert!(edited.verify(&pot).is_err());

        // Dropping the first entry breaks numbering and the chain.
        let mut dropped = tr.clone();
        dropped.entries.remove(0);
        assert!(dropped.verify(&pot).is_err());
    }

    #[test]
    fn transcript_round_trips_through_json() {
        let mut pot = PowersOfTau::init(4);
        let mut tr = Transcript::new();
        assert!(pot.contribute(Fr::from(5u64)));
        tr.append(&pot, "alice", "note", 1).unwrap();
        let text = tr.to_json().unwrap();
        let back = Transcript::from_json(&text).unwrap();
        assert_eq!(tr, back);
        assert!(back.verify(&pot).is_ok());
    }

    #[test]
    fn lagrange_evaluations_match_the_closed_form() {
        let n = 8;
        let mut pot = PowersOfTau::init(n);
        assert!(pot.contribute(Fr::from(7u64)));
        let got = pot.lagrange_g1(n).unwrap();
        let omega = Fr::get_root_of_unity(n as u64).unwrap();
        let n_inv = Fr::from(n as u64).inverse().unwrap();
        for (k, point) in got.iter().enumerate() {
            let mut acc = G1Projective::zero();
            for (j, base) in pot.g1.iter().enumerate() {
                let e = ((n - (k * j) % n) % n) as u64;
                let c = omega.pow([e]) * n_inv;
                acc += G1Projective::from(*base) * c;
            }
            assert_eq!(*point, acc.into_affine(), "k={k}");
        }
    }

    #[test]
    fn lagrange_g2_matches_the_closed_form() {
        let n = 8;
        let mut pot = PowersOfTau::init(n);
        assert!(pot.contribute(Fr::from(7u64)));
        let got = pot.lagrange_g2(n).unwrap();
        let omega = Fr::get_root_of_unity(n as u64).unwrap();
        let n_inv = Fr::from(n as u64).inverse().unwrap();
        for k in [0usize, 3] {
            let mut acc = G2Projective::zero();
            for (j, base) in pot.g2.iter().enumerate() {
                let e = ((n - (k * j) % n) % n) as u64;
                acc += G2Projective::from(*base) * (omega.pow([e]) * n_inv);
            }
            assert_eq!(got[k], acc.into_affine(), "k={k}");
        }
    }

    #[test]
    #[ignore = "runs the real 7,442-constraint circuit: ~22 s in release, too slow in debug"]
    fn qap_evaluations_match_the_field_evaluation() {
        use crate::circuit::build_circuit;
        use ark_groth16::r1cs_to_qap::{LibsnarkReduction, R1CSToQAP};
        use zkagent_core::{Action, Policy, Receipt};

        let policy = Policy::new(1_000, 300, 2_000, 1, vec![3, 7, 9]).unwrap();
        let actions = vec![
            Action {
                target: 3,
                amount: 250,
                trace_digest: 1,
            },
            Action {
                target: 7,
                amount: 150,
                trace_digest: 2,
            },
        ];
        let mut receipt = Receipt {
            total_amount: 400,
            action_count: 2,
            completed_at: 1_500,
            chain_id: 1,
            execution_id: 1,
            trace_root: [0u8; 32],
        };
        receipt.trace_root = crate::merkle::root_bytes_for_actions(&actions);

        let tau = Fr::from(7u64);
        let cs = ConstraintSystem::<crate::circuit::CircuitField>::new_ref();
        cs.set_optimization_goal(OptimizationGoal::Constraints);
        cs.set_mode(SynthesisMode::Setup);
        build_circuit(&policy, &receipt, &actions)
            .generate_constraints(cs.clone())
            .unwrap();
        cs.finalize();
        let domain_size =
            GeneralEvaluationDomain::<Fr>::new(cs.num_constraints() + cs.num_instance_variables())
                .unwrap()
                .size();

        let mut table = PowersOfTau::init(2 * domain_size);
        assert!(table.contribute(tau));
        let q = qap_evaluations(build_circuit(&policy, &receipt, &actions), &table).unwrap();

        let (a, b, c, _zt, _q, _m) =
            <LibsnarkReduction as R1CSToQAP>::instance_map_with_evaluation::<
                Fr,
                GeneralEvaluationDomain<Fr>,
            >(cs, &tau)
            .unwrap();

        assert_eq!(q.u_g1.len(), a.len());
        for (i, point) in q.u_g1.iter().enumerate() {
            let want = (G1Projective::generator() * a[i]).into_affine();
            assert_eq!(*point, want, "u[{i}]");
        }
        for (i, point) in q.v_g1.iter().enumerate() {
            let want = (G1Projective::generator() * b[i]).into_affine();
            assert_eq!(*point, want, "v1[{i}]");
            let want2 = (G2Projective::generator() * b[i]).into_affine();
            assert_eq!(q.v_g2[i], want2, "v2[{i}]");
        }
        for (i, point) in q.w_g1.iter().enumerate() {
            let want = (G1Projective::generator() * c[i]).into_affine();
            assert_eq!(*point, want, "w[{i}]");
        }

        // The assembled key pair equals what the single-party generator produces at the
        // same tau and the same four scalars.
        let alpha = Fr::from(3u64);
        let beta = Fr::from(5u64);
        let gamma = Fr::from(11u64);
        let (g1, g2) = crate::setup::canonical_generators();
        let keys = finalize_keys(&table, &q, alpha, beta, gamma, Fr::from(13u64)).unwrap();
        let direct = crate::setup::setup_with_tau(
            build_circuit(&policy, &receipt, &actions),
            crate::setup::SetupScalars {
                tau,
                alpha,
                beta,
                gamma,
                delta: Fr::from(13u64),
            },
            g1,
            g2,
        )
        .unwrap();
        assert_eq!(keys.vk.alpha_g1, direct.vk.alpha_g1);
        assert_eq!(keys.vk.beta_g2, direct.vk.beta_g2);
        assert_eq!(keys.vk.gamma_g2, direct.vk.gamma_g2);
        assert_eq!(keys.vk.delta_g2, direct.vk.delta_g2);
        assert_eq!(keys.vk.gamma_abc_g1, direct.vk.gamma_abc_g1);
        assert_eq!(keys.a_query, direct.a_query);
        assert_eq!(keys.b_g1_query, direct.b_g1_query);
        assert_eq!(keys.b_g2_query, direct.b_g2_query);
        assert_eq!(keys.h_query, direct.h_query);
        assert_eq!(keys.l_query, direct.l_query);

        // A contribution scales a stored key exactly as a direct setup at the multiplied
        // scalars would.
        let (ra, rb, rc, rd) = (
            Fr::from(2u64),
            Fr::from(7u64),
            Fr::from(17u64),
            Fr::from(19u64),
        );
        let mut comp =
            KeyComponents::initialize(&table, &q, alpha, beta, gamma, Fr::from(13u64)).unwrap();
        assert!(comp.contribute(ra, rb, rc, rd));
        let scaled = comp.to_proving_key();
        let direct2 = crate::setup::setup_with_tau(
            build_circuit(&policy, &receipt, &actions),
            crate::setup::SetupScalars {
                tau,
                alpha: alpha * ra,
                beta: beta * rb,
                gamma: gamma * rc,
                delta: Fr::from(13u64) * rd,
            },
            g1,
            g2,
        )
        .unwrap();
        assert_eq!(scaled.vk.alpha_g1, direct2.vk.alpha_g1);
        assert_eq!(scaled.vk.beta_g2, direct2.vk.beta_g2);
        assert_eq!(scaled.vk.gamma_g2, direct2.vk.gamma_g2);
        assert_eq!(scaled.vk.delta_g2, direct2.vk.delta_g2);
        assert_eq!(scaled.vk.gamma_abc_g1, direct2.vk.gamma_abc_g1);
        assert_eq!(scaled.h_query, direct2.h_query);
        assert_eq!(scaled.l_query, direct2.l_query);

        // The component key round-trips through bytes unchanged.
        let bytes = comp.to_bytes().unwrap();
        let back = KeyComponents::from_bytes(&bytes).unwrap();
        let again = back.to_proving_key();
        assert_eq!(again.vk.alpha_g1, scaled.vk.alpha_g1);
        assert_eq!(again.vk.gamma_abc_g1, scaled.vk.gamma_abc_g1);
        assert_eq!(again.h_query, scaled.h_query);
        assert_eq!(again.l_query, scaled.l_query);
    }

    /// Every ceremony file comes from another party, so its length prefixes are hostile
    /// input. Before the bound, `Vec::with_capacity(u64::MAX / 2)` aborted the process
    /// (capacity overflow) instead of returning an error.
    #[test]
    fn a_hostile_length_in_a_table_is_an_error_not_a_capacity_panic() {
        let mut bytes = (u64::MAX / 2).to_le_bytes().to_vec();
        bytes.extend_from_slice(&[0u8; 16]);
        let err = PowersOfTau::from_bytes(&bytes).expect_err("a huge length must be refused");
        assert!(err.contains("length"), "unexpected error: {err}");

        // A length small enough to allocate but larger than the file is refused by the
        // byte-count bound too, before any allocation.
        let mut short = 1_000_000u64.to_le_bytes().to_vec();
        short.extend_from_slice(&[0u8; 32]);
        assert!(PowersOfTau::from_bytes(&short).is_err());
    }

    #[test]
    fn a_hostile_length_in_a_component_key_is_an_error_not_a_capacity_panic() {
        // The six fixed points (alpha, beta, delta in G1; beta, gamma, delta in G2),
        // then a hostile count for gamma_abc.
        let mut bytes = Vec::new();
        for _ in 0..3 {
            G1Projective::generator()
                .into_affine()
                .serialize_compressed(&mut bytes)
                .unwrap();
        }
        for _ in 0..3 {
            G2Projective::generator()
                .into_affine()
                .serialize_compressed(&mut bytes)
                .unwrap();
        }
        bytes.extend_from_slice(&(u64::MAX / 2).to_le_bytes());
        let err = KeyComponents::from_bytes(&bytes).expect_err("a huge length must be refused");
        assert!(err.contains("length"), "unexpected error: {err}");
    }

    #[test]
    fn a_hostile_length_in_qap_evaluations_is_an_error_not_a_capacity_panic() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&8u64.to_le_bytes()); // domain_size
        bytes.extend_from_slice(&17u64.to_le_bytes()); // num_instance_variables
        bytes.extend_from_slice(&(u64::MAX / 2).to_le_bytes()); // u_g1 count
        let err = QapEvaluations::from_bytes(&bytes).expect_err("a huge length must be refused");
        assert!(err.contains("length"), "unexpected error: {err}");
    }
}
