//! Circuit-specific setup with the evaluation point supplied by the caller.
//!
//! `ark-groth16`'s `Groth16::generate_parameters_with_qap` already takes the four
//! toxic scalars (alpha, beta, gamma, delta) as arguments — but the evaluation
//! point `t` is sampled inside that function from the RNG it is handed, so a
//! ceremony's τ cannot be passed in. This module is that function's body with
//! `t` promoted to an argument, which is the first piece a multi-party trusted
//! setup needs (see `docs/CEREMONY.md`).
//!
//! Nothing here is new cryptography. The constraint synthesis, the R1CS-to-QAP
//! reduction and every group operation are the crate's own; the only change is
//! that the caller decides `t` instead of the RNG.

use ark_bn254::{Bn254, G1Projective, G2Projective};
use ark_ec::{scalar_mul::BatchMulPreprocessing, CurveGroup, PrimeGroup};
use ark_ff::{Field, Zero};
use ark_groth16::r1cs_to_qap::{LibsnarkReduction, R1CSToQAP};
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, OptimizationGoal, SynthesisMode,
};

use crate::circuit::CircuitField;
use crate::prover::ProverError;

/// The five toxic scalars a Groth16 setup is made of: the evaluation point `tau`
/// and the four blinding factors. Whoever knows them can forge proofs; a ceremony
/// is how they are chosen so that no one party does.
#[derive(Debug, Clone, Copy)]
pub struct SetupScalars {
    /// The evaluation point (τ).
    pub tau: CircuitField,
    /// The alpha blinding factor.
    pub alpha: CircuitField,
    /// The beta blinding factor.
    pub beta: CircuitField,
    /// The gamma blinding factor.
    pub gamma: CircuitField,
    /// The delta blinding factor.
    pub delta: CircuitField,
}

/// Build the proving key and verifying key for `circuit` at an explicit
/// evaluation point `tau`.
///
/// Mirrors `Groth16::<Bn254>::generate_parameters_with_qap` (ark-groth16 0.5.0),
/// with `t` taken as a parameter. The generators are passed in too, so a
/// ceremony can use the canonical `G1::generator()` / `G2::generator()` while a
/// test can vary them.
///
/// # Errors
/// [`ProverError::Setup`] when synthesis fails, the domain is too large, or
/// `tau` lies inside the evaluation domain (the vanishing polynomial is zero
/// there, which the crate's `sample_element_outside_domain` would have avoided).
pub fn setup_with_tau<C>(
    circuit: C,
    scalars: SetupScalars,
    g1_generator: G1Projective,
    g2_generator: G2Projective,
) -> Result<ProvingKey<Bn254>, ProverError>
where
    C: ConstraintSynthesizer<CircuitField>,
{
    type D<F> = GeneralEvaluationDomain<F>;

    let SetupScalars {
        tau,
        alpha,
        beta,
        gamma,
        delta,
    } = scalars;

    let cs = ConstraintSystem::<CircuitField>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    circuit
        .generate_constraints(cs.clone())
        .map_err(|e| ProverError::Setup(format!("{e:?}")))?;
    cs.finalize();

    let domain_size = cs.num_constraints() + cs.num_instance_variables();
    let domain = D::new(domain_size)
        .ok_or_else(|| ProverError::Setup("polynomial degree too large".to_string()))?;
    if domain.evaluate_vanishing_polynomial(tau).is_zero() {
        return Err(ProverError::Setup(
            "tau lies inside the evaluation domain".to_string(),
        ));
    }

    let num_instance_variables = cs.num_instance_variables();
    let (a, b, c, zt, qap_num_variables, m_raw) =
        <LibsnarkReduction as R1CSToQAP>::instance_map_with_evaluation::<
            CircuitField,
            D<CircuitField>,
        >(cs, &tau)
        .map_err(|e| ProverError::Setup(format!("{e:?}")))?;

    let non_zero_a: usize = (0..qap_num_variables).filter(|&i| !a[i].is_zero()).count();
    let non_zero_b: usize = (0..qap_num_variables).filter(|&i| !b[i].is_zero()).count();

    let gamma_inverse = gamma
        .inverse()
        .ok_or_else(|| ProverError::Setup("gamma is zero".to_string()))?;
    let delta_inverse = delta
        .inverse()
        .ok_or_else(|| ProverError::Setup("delta is zero".to_string()))?;

    let gamma_abc = (0..num_instance_variables)
        .map(|i| (beta * a[i] + alpha * b[i] + c[i]) * gamma_inverse)
        .collect::<Vec<_>>();

    let l = (num_instance_variables..a.len())
        .map(|i| (beta * a[i] + alpha * b[i] + c[i]) * delta_inverse)
        .collect::<Vec<_>>();

    // Compute B window table
    let g2_table = BatchMulPreprocessing::new(g2_generator, non_zero_b);
    let b_g2_query = g2_table.batch_mul(&b);
    drop(g2_table);

    // Compute G window table
    let num_scalars = non_zero_a + non_zero_b + qap_num_variables + m_raw + 1;
    let g1_table = BatchMulPreprocessing::new(g1_generator, num_scalars);

    let alpha_g1 = g1_generator * alpha;
    let beta_g1 = g1_generator * beta;
    let beta_g2 = g2_generator * beta;
    let delta_g1 = g1_generator * delta;
    let delta_g2 = g2_generator * delta;

    let a_query = g1_table.batch_mul(&a);
    let b_g1_query = g1_table.batch_mul(&b);

    let h_scalars = <LibsnarkReduction as R1CSToQAP>::h_query_scalars::<
        CircuitField,
        D<CircuitField>,
    >(m_raw - 1, tau, zt, delta_inverse)
    .map_err(|e| ProverError::Setup(format!("{e:?}")))?;
    let h_query = g1_table.batch_mul(&h_scalars);
    let l_query = g1_table.batch_mul(&l);

    let gamma_g2 = g2_generator * gamma;
    let gamma_abc_g1 = g1_table.batch_mul(&gamma_abc);
    drop(g1_table);

    let vk = VerifyingKey::<Bn254> {
        alpha_g1: alpha_g1.into_affine(),
        beta_g2: beta_g2.into_affine(),
        gamma_g2: gamma_g2.into_affine(),
        delta_g2: delta_g2.into_affine(),
        gamma_abc_g1,
    };

    Ok(ProvingKey {
        vk,
        beta_g1: beta_g1.into_affine(),
        delta_g1: delta_g1.into_affine(),
        a_query,
        b_g1_query,
        b_g2_query,
        h_query,
        l_query,
    })
}

/// The canonical generators a ceremony would use: the fixed G1 and G2 generators.
pub fn canonical_generators() -> (G1Projective, G2Projective) {
    (G1Projective::generator(), G2Projective::generator())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{build_circuit, public_inputs};
    use ark_ff::{One, UniformRand};
    use ark_groth16::Groth16;
    use ark_snark::SNARK;
    use ark_std::rand::rngs::StdRng;
    use ark_std::rand::SeedableRng;
    use zkagent_core::{Action, Policy, Receipt};

    fn fixtures() -> (Policy, Receipt, Vec<Action>) {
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
        (policy, receipt, actions)
    }

    #[test]
    fn setup_with_tau_produces_a_usable_key_pair() {
        let (policy, receipt, actions) = fixtures();
        let mut grng = StdRng::seed_from_u64(99);
        let tau = CircuitField::rand(&mut grng);
        let alpha = CircuitField::rand(&mut grng);
        let beta = CircuitField::rand(&mut grng);
        let gamma = CircuitField::rand(&mut grng);
        let delta = CircuitField::rand(&mut grng);
        let g1 = G1Projective::rand(&mut grng);
        let g2 = G2Projective::rand(&mut grng);
        let pk = setup_with_tau(
            build_circuit(&policy, &receipt, &actions),
            SetupScalars {
                tau,
                alpha,
                beta,
                gamma,
                delta,
            },
            g1,
            g2,
        )
        .expect("setup");
        let inputs = public_inputs(&policy, &receipt);
        assert_eq!(pk.vk.gamma_abc_g1.len(), inputs.len() + 1);

        // A proof made under this key pair verifies against its own verifying key.
        let verifying = pk.vk.clone();
        let keys = crate::prover::Keys {
            proving: pk,
            verifying,
        };
        let proven = crate::prover::prove(&keys, &policy, &receipt, &actions).expect("prove");
        let proof = proven.proof.to_proof().expect("proof decodes");
        assert!(Groth16::<Bn254>::verify(&keys.verifying, &inputs, &proof).expect("verify"));
    }

    #[test]
    fn the_same_inputs_give_the_same_keys_and_a_different_tau_does_not() {
        let (policy, receipt, actions) = fixtures();
        let (g1, g2) = canonical_generators();
        let build = |tau: u64| {
            setup_with_tau(
                build_circuit(&policy, &receipt, &actions),
                SetupScalars {
                    tau: CircuitField::from(tau),
                    alpha: CircuitField::from(3u64),
                    beta: CircuitField::from(5u64),
                    gamma: CircuitField::from(11u64),
                    delta: CircuitField::from(13u64),
                },
                g1,
                g2,
            )
            .expect("setup")
        };
        assert_eq!(build(7).vk.alpha_g1, build(7).vk.alpha_g1);
        assert_ne!(build(7).vk.gamma_abc_g1, build(8).vk.gamma_abc_g1);
    }

    #[test]
    fn the_reproduced_setup_matches_ark_groth16_at_the_same_tau() {
        // The claim this module makes: with the same tau and escalars it is the crate's
        // own setup. Check it byte-for-byte against `generate_parameters_with_qap` by
        // drawing tau the way the crate's `sample_element_outside_domain` would.
        let (policy, receipt, actions) = fixtures();
        let mut rng = StdRng::seed_from_u64(4242);
        let alpha = CircuitField::rand(&mut rng);
        let beta = CircuitField::rand(&mut rng);
        let gamma = CircuitField::rand(&mut rng);
        let delta = CircuitField::rand(&mut rng);
        let g1 = G1Projective::rand(&mut rng);
        let g2 = G2Projective::rand(&mut rng);

        let mut rng_crate = rng.clone();
        let pk_crate = Groth16::<Bn254>::generate_parameters_with_qap(
            build_circuit(&policy, &receipt, &actions),
            alpha,
            beta,
            gamma,
            delta,
            g1,
            g2,
            &mut rng_crate,
        )
        .expect("crate setup");

        let cs = ConstraintSystem::<CircuitField>::new_ref();
        cs.set_optimization_goal(OptimizationGoal::Constraints);
        cs.set_mode(SynthesisMode::Setup);
        let probe = build_circuit(&policy, &receipt, &actions);
        probe.generate_constraints(cs.clone()).expect("synthesis");
        cs.finalize();
        let domain: GeneralEvaluationDomain<CircuitField> =
            GeneralEvaluationDomain::new(cs.num_constraints() + cs.num_instance_variables())
                .expect("domain");
        let mut rng_tau = rng.clone();
        let tau = domain.sample_element_outside_domain(&mut rng_tau);

        let pk_mine = setup_with_tau(
            build_circuit(&policy, &receipt, &actions),
            SetupScalars {
                tau,
                alpha,
                beta,
                gamma,
                delta,
            },
            g1,
            g2,
        )
        .expect("setup");
        assert_eq!(pk_crate.vk.alpha_g1, pk_mine.vk.alpha_g1);
        assert_eq!(pk_crate.vk.gamma_abc_g1, pk_mine.vk.gamma_abc_g1);
        assert_eq!(pk_crate.a_query, pk_mine.a_query);
        assert_eq!(pk_crate.b_g1_query, pk_mine.b_g1_query);
        assert_eq!(pk_crate.b_g2_query, pk_mine.b_g2_query);
        assert_eq!(pk_crate.h_query, pk_mine.h_query);
        assert_eq!(pk_crate.l_query, pk_mine.l_query);
    }

    #[test]
    fn a_tau_inside_the_domain_is_refused() {
        let (policy, receipt, actions) = fixtures();
        let (g1, g2) = canonical_generators();
        // 1 is a root of unity of the domain, so the vanishing polynomial is zero there.
        let err = setup_with_tau(
            build_circuit(&policy, &receipt, &actions),
            SetupScalars {
                tau: CircuitField::one(),
                alpha: CircuitField::from(3u64),
                beta: CircuitField::from(5u64),
                gamma: CircuitField::from(11u64),
                delta: CircuitField::from(13u64),
            },
            g1,
            g2,
        )
        .unwrap_err();
        assert!(err.to_string().contains("inside the evaluation domain"));
    }
}
