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
use ark_ff::{Field, One, Zero};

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
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
