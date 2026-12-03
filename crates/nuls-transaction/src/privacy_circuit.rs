//! Formal spend/output circuit for the privacy transaction v1 profile.
//!
//! The circuit uses a fixed public-input layout and fixed arity.  Note
//! commitments, nullifiers, spend-key commitments, value balance, and a
//! fixed-depth Poseidon Merkle anchor are all constrained inside Groth16.
//! The legacy SHA3 note/proof path remains separate and is not accepted by
//! this circuit profile.

use std::sync::OnceLock;

use ark_bls12_381::Fr;
use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::{
    constraints::PoseidonSpongeVar, find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge,
};
use ark_crypto_primitives::sponge::CryptographicSponge;
use ark_ff::{BigInteger, One, PrimeField, Zero};
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_r1cs_std::{alloc::AllocVar, boolean::Boolean, fields::fp::FpVar, prelude::*};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use nuls_core::{Amount, NulsHash};

use super::{
    privacy_public_input_field, PrivacyNoteV2, PrivacyTransferData, Transaction, TransactionError,
    TxType, PRIVACY_NATIVE_ASSET_ID,
};

/// V1 deliberately fixes a small proving profile. The wire format remains
/// capable of 16/16, while a future circuit id can expand arity with a new VK.
pub const PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS: usize = 2;
pub const PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS: usize = 2;
pub const PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH: usize = 32;
pub const PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS: usize =
    8 + (PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS * 3) + PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS;

// The fixed VK is regenerated whenever this public-input layout or any
// constraint changes. The first public input is now a transaction-context
// binding field; it is deliberately not a constant version marker.
pub const PRIVACY_CIRCUIT_VERSION: u64 = 3;
const PROOF_PROFILE_MAGIC: &[u8; 4] = b"NSP3";
const DOMAIN_AUTHORIZATION: &[u8] = b"NULS-PRIVACY-CONTEXT-AUTH-V3";
const DOMAIN_NOTE: &[u8] = b"NULS-PRIVACY-CIRCUIT-NOTE-V1";
const DOMAIN_SPEND_KEY: &[u8] = b"NULS-PRIVACY-CIRCUIT-SPEND-KEY-V1";
const DOMAIN_NULLIFIER: &[u8] = b"NULS-PRIVACY-CIRCUIT-NULLIFIER-V1";
const DOMAIN_MERKLE_LEAF: &[u8] = b"NULS-PRIVACY-CIRCUIT-MERKLE-LEAF-V1";
const DOMAIN_MERKLE_NODE: &[u8] = b"NULS-PRIVACY-CIRCUIT-MERKLE-NODE-V1";
const DOMAIN_EMPTY_LEAF: &[u8] = b"NULS-PRIVACY-CIRCUIT-MERKLE-EMPTY-LEAF-V1";
// Public deterministic test fixture, not the result of a trusted ceremony.
// A mainnet policy must never approve this artifact.
const FIXED_VK_HEX: &str = include_str!("privacy_spend_output_v3.vk.hex");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyCircuitMerklePathNode {
    pub sibling: NulsHash,
    pub sibling_is_left: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacySpendInputWitness {
    pub note: PrivacyNoteV2,
    pub spending_key: [u8; 32],
    pub merkle_path: Vec<PrivacyCircuitMerklePathNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacySpendOutputWitness {
    pub note: PrivacyNoteV2,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrivacySpendOutputWitnessBundle {
    pub inputs: Vec<PrivacySpendInputWitness>,
    pub outputs: Vec<PrivacySpendOutputWitness>,
}

#[derive(Clone)]
pub struct PrivacySpendOutputCircuit {
    pub public_inputs: Option<Vec<Fr>>,
    pub context_witness: Option<Fr>,
    pub inputs: Vec<Option<PrivacySpendInputWitness>>,
    pub outputs: Vec<Option<PrivacySpendOutputWitness>>,
}

impl PrivacySpendOutputCircuit {
    pub fn setup(public_inputs: Vec<Fr>) -> Self {
        Self {
            public_inputs: Some(public_inputs),
            context_witness: None,
            inputs: vec![None; PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS],
            outputs: vec![None; PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS],
        }
    }

    pub fn for_witness(
        tx_type: TxType,
        data: &PrivacyTransferData,
        witness: PrivacySpendOutputWitnessBundle,
    ) -> Result<Self, TransactionError> {
        Self::for_witness_with_context(tx_type, 1, Fr::from(PRIVACY_CIRCUIT_VERSION), data, witness)
    }

    pub fn for_witness_with_context(
        tx_type: TxType,
        chain_id: u16,
        context_binding: Fr,
        data: &PrivacyTransferData,
        witness: PrivacySpendOutputWitnessBundle,
    ) -> Result<Self, TransactionError> {
        validate_bundle(tx_type, chain_id, data, &witness)?;
        let mut public_inputs = privacy_spend_output_v1_public_inputs_with_context(
            tx_type,
            chain_id,
            context_binding,
            data,
        )?;
        let auth_start = PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS - PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS;
        for (index, input) in witness.inputs.iter().enumerate() {
            let key = bytes_to_two_fields(&input.spending_key);
            public_inputs[auth_start + index] = poseidon_hash(&[
                domain_field(DOMAIN_AUTHORIZATION),
                context_binding,
                key[0],
                key[1],
            ]);
        }
        let mut inputs = vec![None; PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS];
        for (slot, input) in witness.inputs.into_iter().enumerate() {
            inputs[slot] = Some(input);
        }
        let mut outputs = vec![None; PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS];
        for (slot, output) in witness.outputs.into_iter().enumerate() {
            outputs[slot] = Some(output);
        }
        Ok(Self {
            public_inputs: Some(public_inputs),
            context_witness: Some(context_binding),
            inputs,
            outputs,
        })
    }
}

impl ConstraintSynthesizer<Fr> for PrivacySpendOutputCircuit {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<Fr>,
    ) -> std::result::Result<(), SynthesisError> {
        let public = self
            .public_inputs
            .as_ref()
            .ok_or(SynthesisError::AssignmentMissing)?;
        if public.len() != PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS {
            return Err(SynthesisError::Unsatisfiable);
        }

        let mut public_vars = Vec::with_capacity(public.len());
        for value in public {
            public_vars.push(FpVar::new_input(cs.clone(), || Ok(*value))?);
        }
        let context_binding = &public_vars[0];
        let context_witness = FpVar::new_witness(cs.clone(), || {
            self.context_witness
                .ok_or(SynthesisError::AssignmentMissing)
        })?;
        context_binding.enforce_equal(&context_witness)?;
        let chain_id = &public_vars[1];
        let tx_type = &public_vars[2];
        let input_count = &public_vars[3];
        let output_count = &public_vars[4];
        let transparent_input = &public_vars[5];
        let transparent_output = &public_vars[6];
        let fee = &public_vars[7];

        let input_public_start = 8;
        let output_public_start = input_public_start + PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS * 2;

        let mut input_nullifiers = Vec::with_capacity(PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS);
        let mut input_anchors = Vec::with_capacity(PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS);
        for index in 0..PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS {
            input_nullifiers.push(public_vars[input_public_start + index * 2].clone());
            input_anchors.push(public_vars[input_public_start + index * 2 + 1].clone());
        }
        let output_commitments = (0..PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS)
            .map(|index| public_vars[output_public_start + index].clone())
            .collect::<Vec<_>>();

        let input_actives = allocate_active_slots(
            cs.clone(),
            input_count,
            public[3].into_bigint().as_ref()[0],
            PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS,
        )?;
        let output_actives = allocate_active_slots(
            cs.clone(),
            output_count,
            public[4].into_bigint().as_ref()[0],
            PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS,
        )?;

        let mut input_amounts = Vec::with_capacity(PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS);
        let mut output_amounts = Vec::with_capacity(PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS);

        for index in 0..PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS {
            let active = input_actives[index].clone();
            let witness = self.inputs.get(index).cloned().flatten();
            let (amount, chain, asset, viewing_key, spend_commitment, randomness, spend_key) =
                allocate_input_note(cs.clone(), witness.as_ref())?;

            enforce_zero_if_inactive(&active, &amount)?;
            enforce_zero_if_inactive(&active, &chain)?;
            enforce_zero_if_inactive(&active, &asset)?;
            enforce_zero_if_inactive(&active, &viewing_key)?;
            enforce_zero_if_inactive(&active, &spend_commitment)?;
            for value in &randomness {
                enforce_zero_if_inactive(&active, value)?;
            }
            for value in &spend_key {
                enforce_zero_if_inactive(&active, value)?;
            }
            enforce_conditional_equal(&active, &chain, chain_id)?;
            enforce_conditional_equal(
                &active,
                &asset,
                &FpVar::constant(Fr::from(PRIVACY_NATIVE_ASSET_ID as u64)),
            )?;

            let spend_key_hash = poseidon_hash_var(&[
                FpVar::constant(domain_field(DOMAIN_SPEND_KEY)),
                spend_key[0].clone(),
                spend_key[1].clone(),
            ])?;
            let spend_key_hash_check = spend_key_hash.is_eq(&spend_commitment)?;
            (active.clone() & &(!spend_key_hash_check)).enforce_equal(&Boolean::FALSE)?;

            let note_commitment = poseidon_hash_var(&[
                FpVar::constant(domain_field(DOMAIN_NOTE)),
                amount.clone(),
                chain.clone(),
                asset.clone(),
                viewing_key.clone(),
                spend_commitment.clone(),
                randomness[0].clone(),
                randomness[1].clone(),
            ])?;
            let nullifier = poseidon_hash_var(&[
                FpVar::constant(domain_field(DOMAIN_NULLIFIER)),
                note_commitment.clone(),
                spend_commitment.clone(),
            ])?;
            enforce_conditional_equal(&active, &nullifier, &input_nullifiers[index])?;
            // Bind the transaction context to the same secret which authorizes
            // this input. Equality to a free witness copy is not authorization.
            let authorization = poseidon_hash_var(&[
                FpVar::constant(domain_field(DOMAIN_AUTHORIZATION)),
                context_binding.clone(),
                spend_key[0].clone(),
                spend_key[1].clone(),
            ])?;
            let authorization_public = &public_vars[PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS
                - PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS
                + index];
            enforce_conditional_equal(&active, &authorization, authorization_public)?;
            enforce_zero_if_inactive(&active, authorization_public)?;
            enforce_zero_if_inactive(&active, &input_anchors[index])?;
            enforce_nonzero_if_active(&active, &amount)?;

            let witness_path = witness
                .as_ref()
                .map(|value| value.merkle_path.as_slice())
                .unwrap_or(&[]);
            if witness_path.len() > PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH {
                return Err(SynthesisError::Unsatisfiable);
            }
            let mut current = poseidon_hash_var(&[
                FpVar::constant(domain_field(DOMAIN_MERKLE_LEAF)),
                note_commitment,
            ])?;
            for depth in 0..PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH {
                let node = witness_path.get(depth);
                let sibling = FpVar::new_witness(cs.clone(), || {
                    Ok(node
                        .map(|node| nuls_hash_to_field(&node.sibling))
                        .transpose()
                        .map_err(|_| SynthesisError::AssignmentMissing)?
                        .unwrap_or_else(Fr::zero))
                })?;
                let sibling_is_left = Boolean::new_witness(cs.clone(), || {
                    Ok(node.map(|node| node.sibling_is_left).unwrap_or(false))
                })?;
                enforce_zero_if_inactive(&active, &sibling)?;
                enforce_zero_if_inactive_bool(&active, &sibling_is_left)?;
                let left = sibling_is_left.select(&sibling, &current)?;
                let right = sibling_is_left.select(&current, &sibling)?;
                current = poseidon_hash_var(&[
                    FpVar::constant(domain_field(DOMAIN_MERKLE_NODE)),
                    left,
                    right,
                ])?;
            }
            enforce_conditional_equal(&active, &current, &input_anchors[index])?;
            input_amounts.push((active, amount));
        }

        for index in 0..PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS {
            let active = output_actives[index].clone();
            let witness = self.outputs.get(index).cloned().flatten();
            let (amount, chain, asset, viewing_key, spend_commitment, randomness) =
                allocate_output_note(cs.clone(), witness.as_ref())?;
            enforce_zero_if_inactive(&active, &amount)?;
            enforce_zero_if_inactive(&active, &chain)?;
            enforce_zero_if_inactive(&active, &asset)?;
            enforce_zero_if_inactive(&active, &viewing_key)?;
            enforce_zero_if_inactive(&active, &spend_commitment)?;
            for value in &randomness {
                enforce_zero_if_inactive(&active, value)?;
            }
            enforce_conditional_equal(&active, &chain, chain_id)?;
            enforce_conditional_equal(
                &active,
                &asset,
                &FpVar::constant(Fr::from(PRIVACY_NATIVE_ASSET_ID as u64)),
            )?;
            let commitment = poseidon_hash_var(&[
                FpVar::constant(domain_field(DOMAIN_NOTE)),
                amount.clone(),
                chain,
                asset,
                viewing_key,
                spend_commitment,
                randomness[0].clone(),
                randomness[1].clone(),
            ])?;
            enforce_conditional_equal(&active, &commitment, &output_commitments[index])?;
            enforce_nonzero_if_active(&active, &amount)?;
            output_amounts.push((active, amount));
        }

        enforce_type_and_value_balance(
            tx_type,
            input_count,
            transparent_input,
            transparent_output,
            fee,
            &input_amounts,
            &output_amounts,
        )?;
        Ok(())
    }
}

pub fn privacy_spend_output_v1_public_inputs(
    tx_type: TxType,
    data: &PrivacyTransferData,
) -> Result<Vec<Fr>, TransactionError> {
    privacy_spend_output_v1_public_inputs_with_context(
        tx_type,
        1,
        Fr::from(PRIVACY_CIRCUIT_VERSION),
        data,
    )
}

pub fn privacy_spend_output_v1_public_inputs_for_transaction(
    transaction: &Transaction,
    data: &PrivacyTransferData,
) -> Result<Vec<Fr>, TransactionError> {
    let context_binding = privacy_public_input_field(data.public_inputs_hash(transaction));
    privacy_spend_output_v1_public_inputs_with_context(
        transaction.tx_type,
        transaction.chain_id.get(),
        context_binding,
        data,
    )
}

pub fn privacy_spend_output_v1_public_inputs_with_context(
    tx_type: TxType,
    chain_id: u16,
    context_binding: Fr,
    data: &PrivacyTransferData,
) -> Result<Vec<Fr>, TransactionError> {
    if data.inputs.len() > PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS
        || data.outputs.len() > PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS
    {
        return Err(TransactionError::InvalidPrivacy(
            "privacy circuit arity exceeds the fixed spend/output profile".to_owned(),
        ));
    }
    let mut public = Vec::with_capacity(PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS);
    public.push(context_binding);
    public.push(Fr::from(chain_id as u64));
    public.push(Fr::from(tx_type as u16));
    public.push(Fr::from(data.inputs.len() as u64));
    public.push(Fr::from(data.outputs.len() as u64));
    public.push(amount_field(data.transparent_input));
    public.push(amount_field(data.transparent_output));
    public.push(amount_field(data.fee));
    for input in data.inputs.iter().take(PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS) {
        public.push(nuls_hash_to_field(&input.nullifier)?);
        public.push(nuls_hash_to_field(&input.anchor)?);
    }
    for _ in data.inputs.len()..PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS {
        public.push(Fr::zero());
        public.push(Fr::zero());
    }
    for output in data
        .outputs
        .iter()
        .take(PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS)
    {
        public.push(nuls_hash_to_field(&output.commitment)?);
    }
    for _ in data.outputs.len()..PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS {
        public.push(Fr::zero());
    }
    // The verifier fills these from the versioned proof envelope. The circuit
    // checks them against the input secret and the transaction context.
    public.extend([Fr::zero(); PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS]);
    Ok(public)
}

pub fn privacy_circuit_spending_key_commitment(spending_key: &[u8; 32]) -> NulsHash {
    let fields = bytes_to_two_fields(spending_key);
    field_to_nuls_hash(poseidon_hash(&[
        domain_field(DOMAIN_SPEND_KEY),
        fields[0],
        fields[1],
    ]))
}

pub fn privacy_circuit_note_commitment(note: &PrivacyNoteV2) -> Result<NulsHash, TransactionError> {
    note.validate()?;
    let spend_commitment = nuls_hash_to_field(&note.spending_key_commitment)?;
    Ok(field_to_nuls_hash(poseidon_hash(&note_fields(
        note,
        spend_commitment,
    ))))
}

pub fn privacy_circuit_nullifier(
    note: &PrivacyNoteV2,
    spending_key: &[u8; 32],
) -> Result<NulsHash, TransactionError> {
    note.validate()?;
    let expected = privacy_circuit_spending_key_commitment(spending_key);
    if note.spending_key_commitment != expected {
        return Err(TransactionError::InvalidPrivacy(
            "spending key does not match the note spend-key commitment".to_owned(),
        ));
    }
    let commitment = nuls_hash_to_field(&privacy_circuit_note_commitment(note)?)?;
    let spend_commitment = nuls_hash_to_field(&expected)?;
    Ok(field_to_nuls_hash(poseidon_hash(&[
        domain_field(DOMAIN_NULLIFIER),
        commitment,
        spend_commitment,
    ])))
}

pub fn privacy_circuit_merkle_root_from_commitments(
    commitments: impl IntoIterator<Item = NulsHash>,
) -> NulsHash {
    let mut nodes = std::collections::BTreeMap::<u64, Fr>::new();
    for (position, commitment) in commitments.into_iter().enumerate() {
        nodes.insert(
            position as u64,
            poseidon_hash(&[
                domain_field(DOMAIN_MERKLE_LEAF),
                hash_to_field_lossy(&commitment),
            ]),
        );
    }
    let empty = empty_subtree_roots();
    for depth in 0..PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH {
        let parent_indices = nodes
            .keys()
            .map(|index| index / 2)
            .collect::<std::collections::BTreeSet<_>>();
        let mut next = std::collections::BTreeMap::new();
        for parent in parent_indices {
            let left = nodes.get(&(parent * 2)).copied().unwrap_or(empty[depth]);
            let right = nodes
                .get(&(parent * 2 + 1))
                .copied()
                .unwrap_or(empty[depth]);
            let value = if left == empty[depth] && right == empty[depth] {
                empty[depth + 1]
            } else {
                poseidon_hash(&[domain_field(DOMAIN_MERKLE_NODE), left, right])
            };
            next.insert(parent, value);
        }
        nodes = next;
    }
    field_to_nuls_hash(
        nodes
            .get(&0)
            .copied()
            .unwrap_or(empty[PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH]),
    )
}

pub fn privacy_circuit_merkle_path_from_commitments(
    commitments: &[NulsHash],
    position: usize,
) -> Result<Vec<PrivacyCircuitMerklePathNode>, TransactionError> {
    if position >= commitments.len() {
        return Err(TransactionError::InvalidPrivacy(
            "privacy circuit Merkle position is out of bounds".to_owned(),
        ));
    }
    let mut nodes = std::collections::BTreeMap::<u64, Fr>::new();
    for (index, commitment) in commitments.iter().enumerate() {
        nodes.insert(
            index as u64,
            poseidon_hash(&[
                domain_field(DOMAIN_MERKLE_LEAF),
                hash_to_field_lossy(commitment),
            ]),
        );
    }
    let empty = empty_subtree_roots();
    let mut index = position as u64;
    let mut path = Vec::with_capacity(PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH);
    for depth in 0..PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH {
        let sibling_index = if index.is_multiple_of(2) {
            index + 1
        } else {
            index - 1
        };
        let sibling = nodes.get(&sibling_index).copied().unwrap_or(empty[depth]);
        path.push(PrivacyCircuitMerklePathNode {
            sibling: field_to_nuls_hash(sibling),
            sibling_is_left: !index.is_multiple_of(2),
        });
        let parent_indices = nodes
            .keys()
            .map(|node_index| node_index / 2)
            .collect::<std::collections::BTreeSet<_>>();
        let mut next = std::collections::BTreeMap::new();
        for parent in parent_indices {
            let left = nodes.get(&(parent * 2)).copied().unwrap_or(empty[depth]);
            let right = nodes
                .get(&(parent * 2 + 1))
                .copied()
                .unwrap_or(empty[depth]);
            let value = if left == empty[depth] && right == empty[depth] {
                empty[depth + 1]
            } else {
                poseidon_hash(&[domain_field(DOMAIN_MERKLE_NODE), left, right])
            };
            next.insert(parent, value);
        }
        nodes = next;
        index /= 2;
    }
    Ok(path)
}

pub fn privacy_circuit_verify_merkle_path(
    commitment: &NulsHash,
    position: u64,
    root: &NulsHash,
    path: &[PrivacyCircuitMerklePathNode],
) -> Result<bool, TransactionError> {
    if path.len() != PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH || position >= (1u64 << 32) {
        return Ok(false);
    }
    let mut current = poseidon_hash(&[
        domain_field(DOMAIN_MERKLE_LEAF),
        nuls_hash_to_field(commitment)?,
    ]);
    for (depth, node) in path.iter().enumerate() {
        let left = ((position >> depth) & 1) == 1;
        if left != node.sibling_is_left {
            return Ok(false);
        }
        let sibling = nuls_hash_to_field(&node.sibling)?;
        current = if left {
            poseidon_hash(&[domain_field(DOMAIN_MERKLE_NODE), sibling, current])
        } else {
            poseidon_hash(&[domain_field(DOMAIN_MERKLE_NODE), current, sibling])
        };
    }
    Ok(current == nuls_hash_to_field(root)?)
}

pub fn privacy_circuit_validate_commitment(commitment: &NulsHash) -> Result<(), TransactionError> {
    nuls_hash_to_field(commitment).map(|_| ())
}

pub fn privacy_spend_output_v1_verifying_key_bytes() -> &'static [u8] {
    static VK: OnceLock<Vec<u8>> = OnceLock::new();
    VK.get_or_init(|| decode_hex(FIXED_VK_HEX).expect("checked-in privacy VK hex is valid"))
        .as_slice()
}

pub fn privacy_spend_output_v1_verifying_key_hash() -> NulsHash {
    NulsHash::digest(privacy_spend_output_v1_verifying_key_bytes())
}

pub fn verify_privacy_spend_output_v1_proof(
    mut proof_bytes: &[u8],
    public_inputs: &[Fr],
) -> Result<(), TransactionError> {
    if public_inputs.len() != PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS {
        return Err(TransactionError::InvalidPrivacy(
            "privacy spend/output public input vector has the wrong length".to_owned(),
        ));
    }
    if !proof_bytes.starts_with(PROOF_PROFILE_MAGIC) {
        return Err(TransactionError::InvalidPrivacy(
            "unsupported spend/output circuit profile".to_owned(),
        ));
    }
    proof_bytes = &proof_bytes[PROOF_PROFILE_MAGIC.len()..];
    let mut public_inputs = public_inputs.to_vec();
    let auth_start = PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS - PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS;
    for index in 0..PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS {
        let bytes = proof_bytes.get(..32).ok_or_else(|| {
            TransactionError::InvalidPrivacy("truncated authorization fields".to_owned())
        })?;
        let field = Fr::from_le_bytes_mod_order(bytes);
        if field.into_bigint().to_bytes_le() != bytes {
            return Err(TransactionError::InvalidPrivacy(
                "noncanonical authorization field".to_owned(),
            ));
        }
        public_inputs[auth_start + index] = field;
        proof_bytes = &proof_bytes[32..];
    }
    let verifying_key_bytes = privacy_spend_output_v1_verifying_key_bytes();
    let mut verifying_key_reader = verifying_key_bytes;
    let verifying_key =
        VerifyingKey::<ark_bls12_381::Bls12_381>::deserialize_compressed(&mut verifying_key_reader)
            .map_err(|error| {
                TransactionError::InvalidPrivacy(format!("decode fixed privacy VK: {error}"))
            })?;
    if !verifying_key_reader.is_empty() {
        return Err(TransactionError::InvalidPrivacy(
            "fixed privacy VK contains trailing bytes".to_owned(),
        ));
    }
    let mut canonical_verifying_key = Vec::new();
    verifying_key
        .serialize_compressed(&mut canonical_verifying_key)
        .map_err(|error| {
            TransactionError::InvalidPrivacy(format!("encode canonical fixed privacy VK: {error}"))
        })?;
    if canonical_verifying_key.as_slice() != verifying_key_bytes {
        return Err(TransactionError::InvalidPrivacy(
            "fixed privacy VK is not canonical compressed encoding".to_owned(),
        ));
    }

    let original_proof_bytes = proof_bytes;
    let proof = Proof::<ark_bls12_381::Bls12_381>::deserialize_compressed(&mut proof_bytes)
        .map_err(|error| {
            TransactionError::InvalidPrivacy(format!("decode privacy proof: {error}"))
        })?;
    if !proof_bytes.is_empty() {
        return Err(TransactionError::InvalidPrivacy(
            "privacy spend/output proof contains trailing bytes".to_owned(),
        ));
    }
    let mut canonical_proof = Vec::new();
    proof
        .serialize_compressed(&mut canonical_proof)
        .map_err(|error| {
            TransactionError::InvalidPrivacy(format!("encode canonical privacy proof: {error}"))
        })?;
    if canonical_proof.as_slice() != original_proof_bytes {
        return Err(TransactionError::InvalidPrivacy(
            "privacy spend/output proof is not canonical compressed encoding".to_owned(),
        ));
    }
    let prepared = ark_groth16::prepare_verifying_key(&verifying_key);
    Groth16::<ark_bls12_381::Bls12_381>::verify_proof(&prepared, &proof, &public_inputs)
        .map_err(|error| {
            TransactionError::InvalidPrivacy(format!("verify spend/output proof: {error}"))
        })?
        .then_some(())
        .ok_or_else(|| TransactionError::InvalidPrivacy("spend/output proof rejected".to_owned()))
}

pub fn prove_privacy_spend_output_v1<R: ark_std::rand::RngCore + ark_std::rand::CryptoRng>(
    proving_key_bytes: &[u8],
    tx_type: TxType,
    data: &PrivacyTransferData,
    witness: PrivacySpendOutputWitnessBundle,
    rng: &mut R,
) -> Result<Vec<u8>, TransactionError> {
    let circuit = PrivacySpendOutputCircuit::for_witness(tx_type, data, witness)?;
    prove_privacy_spend_output_v1_with_circuit(proving_key_bytes, circuit, rng)
}

pub fn prove_privacy_spend_output_v1_for_transaction<
    R: ark_std::rand::RngCore + ark_std::rand::CryptoRng,
>(
    proving_key_bytes: &[u8],
    transaction: &Transaction,
    witness: PrivacySpendOutputWitnessBundle,
    rng: &mut R,
) -> Result<Vec<u8>, TransactionError> {
    let data = transaction.privacy_transfer_data()?;
    let context_binding = privacy_public_input_field(data.public_inputs_hash(transaction));
    let circuit = PrivacySpendOutputCircuit::for_witness_with_context(
        transaction.tx_type,
        transaction.chain_id.get(),
        context_binding,
        &data,
        witness,
    )?;
    prove_privacy_spend_output_v1_with_circuit(proving_key_bytes, circuit, rng)
}

/// Reuse a trusted, already loaded proving key across local wallet proofs.
/// Witness validation, circuit constraints and proof encoding are identical to
/// the byte-loading API. The key must still match the pinned test profile VK.
pub fn prove_privacy_spend_output_v1_for_transaction_with_key<
    R: ark_std::rand::RngCore + ark_std::rand::CryptoRng,
>(
    proving_key: &ProvingKey<ark_bls12_381::Bls12_381>,
    transaction: &Transaction,
    witness: PrivacySpendOutputWitnessBundle,
    rng: &mut R,
) -> Result<Vec<u8>, TransactionError> {
    let data = transaction.privacy_transfer_data()?;
    let context = privacy_public_input_field(data.public_inputs_hash(transaction));
    let circuit = PrivacySpendOutputCircuit::for_witness_with_context(
        transaction.tx_type,
        transaction.chain_id.get(),
        context,
        &data,
        witness,
    )?;
    prove_privacy_spend_output_v1_with_key_and_circuit(proving_key, circuit, rng)
}

fn prove_privacy_spend_output_v1_with_circuit<
    R: ark_std::rand::RngCore + ark_std::rand::CryptoRng,
>(
    mut proving_key_bytes: &[u8],
    circuit: PrivacySpendOutputCircuit,
    rng: &mut R,
) -> Result<Vec<u8>, TransactionError> {
    let original_proving_key_bytes = proving_key_bytes;
    let proving_key =
        ProvingKey::<ark_bls12_381::Bls12_381>::deserialize_compressed(&mut proving_key_bytes)
            .map_err(|error| {
                TransactionError::InvalidPrivacy(format!("decode privacy proving key: {error}"))
            })?;
    if !proving_key_bytes.is_empty() {
        return Err(TransactionError::InvalidPrivacy(
            "privacy proving key contains trailing bytes".to_owned(),
        ));
    }
    let mut canonical_proving_key = Vec::new();
    proving_key
        .serialize_compressed(&mut canonical_proving_key)
        .map_err(|error| {
            TransactionError::InvalidPrivacy(format!(
                "encode canonical privacy proving key: {error}"
            ))
        })?;
    if canonical_proving_key.as_slice() != original_proving_key_bytes {
        return Err(TransactionError::InvalidPrivacy(
            "privacy proving key is not canonical compressed encoding".to_owned(),
        ));
    }
    prove_privacy_spend_output_v1_with_key_and_circuit(&proving_key, circuit, rng)
}

fn prove_privacy_spend_output_v1_with_key_and_circuit<
    R: ark_std::rand::RngCore + ark_std::rand::CryptoRng,
>(
    proving_key: &ProvingKey<ark_bls12_381::Bls12_381>,
    circuit: PrivacySpendOutputCircuit,
    rng: &mut R,
) -> Result<Vec<u8>, TransactionError> {
    let mut key_identity = Vec::new();
    proving_key
        .vk
        .serialize_compressed(&mut key_identity)
        .map_err(|e| {
            TransactionError::InvalidPrivacy(format!("encode proving-key identity: {e}"))
        })?;
    if key_identity != privacy_spend_output_v1_verifying_key_bytes() {
        return Err(TransactionError::InvalidPrivacy(
            "proving key does not match the pinned circuit profile".to_owned(),
        ));
    }
    let public = circuit.public_inputs.as_ref().ok_or_else(|| {
        TransactionError::InvalidPrivacy("missing circuit public inputs".to_owned())
    })?;
    let mut bytes = PROOF_PROFILE_MAGIC.to_vec();
    for field in
        &public[PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS - PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS..]
    {
        bytes.extend_from_slice(&field.into_bigint().to_bytes_le());
    }
    let proof =
        Groth16::<ark_bls12_381::Bls12_381>::prove(proving_key, circuit, rng).map_err(|error| {
            TransactionError::InvalidPrivacy(format!("prove spend/output circuit: {error}"))
        })?;
    proof.serialize_compressed(&mut bytes).map_err(|error| {
        TransactionError::InvalidPrivacy(format!("encode privacy proof: {error}"))
    })?;
    Ok(bytes)
}

fn validate_bundle(
    tx_type: TxType,
    chain_id: u16,
    data: &PrivacyTransferData,
    witness: &PrivacySpendOutputWitnessBundle,
) -> Result<(), TransactionError> {
    if witness.inputs.len() != data.inputs.len() || witness.outputs.len() != data.outputs.len() {
        return Err(TransactionError::InvalidPrivacy(
            "spend/output witness arity does not match the transaction".to_owned(),
        ));
    }
    if data.inputs.len() > PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS
        || data.outputs.len() > PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS
    {
        return Err(TransactionError::InvalidPrivacy(
            "spend/output witness exceeds the fixed circuit arity".to_owned(),
        ));
    }
    for (input, witness_input) in data.inputs.iter().zip(&witness.inputs) {
        if witness_input.note.asset_chain_id != chain_id
            || witness_input.note.asset_id != PRIVACY_NATIVE_ASSET_ID
        {
            return Err(TransactionError::InvalidPrivacy(
                "formal privacy note must use the current chain's native asset".to_owned(),
            ));
        }
        if witness_input.merkle_path.len() != PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH {
            return Err(TransactionError::InvalidPrivacy(
                "spend/output Merkle path must have exactly 32 nodes".to_owned(),
            ));
        }
        if privacy_circuit_nullifier(&witness_input.note, &witness_input.spending_key)?
            != input.nullifier
        {
            return Err(TransactionError::InvalidPrivacy(
                "spend witness nullifier does not match the transaction".to_owned(),
            ));
        }
        if privacy_circuit_note_commitment(&witness_input.note)? == NulsHash::default() {
            return Err(TransactionError::InvalidPrivacy(
                "spend witness note commitment is empty".to_owned(),
            ));
        }
    }
    for (output, witness_output) in data.outputs.iter().zip(&witness.outputs) {
        if witness_output.note.asset_chain_id != chain_id
            || witness_output.note.asset_id != PRIVACY_NATIVE_ASSET_ID
        {
            return Err(TransactionError::InvalidPrivacy(
                "formal privacy note must use the current chain's native asset".to_owned(),
            ));
        }
        if privacy_circuit_note_commitment(&witness_output.note)? != output.commitment {
            return Err(TransactionError::InvalidPrivacy(
                "output witness commitment does not match the transaction".to_owned(),
            ));
        }
    }
    let value_witness = super::PrivacyValueBalanceWitness {
        input_amounts: witness
            .inputs
            .iter()
            .map(|input| input.note.amount)
            .collect(),
        output_amounts: witness
            .outputs
            .iter()
            .map(|output| output.note.amount)
            .collect(),
        transparent_input: data.transparent_input,
        transparent_output: data.transparent_output,
        fee: data.fee,
    };
    data.validate_value_balance_witness(tx_type, &value_witness)
}

fn allocate_input_note(
    cs: ConstraintSystemRef<Fr>,
    witness: Option<&PrivacySpendInputWitness>,
) -> Result<
    (
        FpVar<Fr>,
        FpVar<Fr>,
        FpVar<Fr>,
        FpVar<Fr>,
        FpVar<Fr>,
        [FpVar<Fr>; 2],
        [FpVar<Fr>; 2],
    ),
    SynthesisError,
> {
    let note = witness.map(|input| &input.note);
    let spend_key = witness.map(|input| input.spending_key);
    let (amount, chain, asset, viewing_key, spend_commitment, randomness) =
        allocate_note_fields(cs.clone(), note)?;
    let key_fields = bytes_to_two_fields(&spend_key.unwrap_or([0u8; 32]));
    let key = [
        FpVar::new_witness(cs.clone(), || Ok(key_fields[0]))?,
        FpVar::new_witness(cs, || Ok(key_fields[1]))?,
    ];
    Ok((
        amount,
        chain,
        asset,
        viewing_key,
        spend_commitment,
        randomness,
        key,
    ))
}

fn allocate_output_note(
    cs: ConstraintSystemRef<Fr>,
    witness: Option<&PrivacySpendOutputWitness>,
) -> Result<
    (
        FpVar<Fr>,
        FpVar<Fr>,
        FpVar<Fr>,
        FpVar<Fr>,
        FpVar<Fr>,
        [FpVar<Fr>; 2],
    ),
    SynthesisError,
> {
    allocate_note_fields(cs, witness.map(|output| &output.note))
}

fn allocate_note_fields(
    cs: ConstraintSystemRef<Fr>,
    note: Option<&PrivacyNoteV2>,
) -> Result<
    (
        FpVar<Fr>,
        FpVar<Fr>,
        FpVar<Fr>,
        FpVar<Fr>,
        FpVar<Fr>,
        [FpVar<Fr>; 2],
    ),
    SynthesisError,
> {
    let fields = note.map(note_field_values).unwrap_or([Fr::zero(); 7]);
    let amount = FpVar::new_witness(cs.clone(), || Ok(fields[0]))?;
    enforce_amount_range(&amount)?;
    Ok((
        amount,
        FpVar::new_witness(cs.clone(), || Ok(fields[1]))?,
        FpVar::new_witness(cs.clone(), || Ok(fields[2]))?,
        FpVar::new_witness(cs.clone(), || Ok(fields[3]))?,
        FpVar::new_witness(cs.clone(), || Ok(fields[4]))?,
        [
            FpVar::new_witness(cs.clone(), || Ok(fields[5]))?,
            FpVar::new_witness(cs, || Ok(fields[6]))?,
        ],
    ))
}

fn enforce_amount_range(amount: &FpVar<Fr>) -> Result<(), SynthesisError> {
    // Canonical field decomposition, followed by an integer bound. With at
    // most two u128 notes per side, balance sums cannot wrap the 255-bit field.
    for bit in amount.to_bits_le()?.iter().skip(128) {
        bit.enforce_equal(&Boolean::FALSE)?;
    }
    Ok(())
}

fn note_field_values(note: &PrivacyNoteV2) -> [Fr; 7] {
    let viewing_key_hash = super::viewing_key_hash(&note.recipient_viewing_key);
    let viewing_key_field = hash_to_field_lossy(&viewing_key_hash);
    let spend_commitment = hash_to_field_lossy(&note.spending_key_commitment);
    let random = bytes_to_two_fields(&note.randomness);
    [
        amount_field(note.amount),
        Fr::from(note.asset_chain_id as u64),
        Fr::from(note.asset_id as u64),
        viewing_key_field,
        spend_commitment,
        random[0],
        random[1],
    ]
}

fn note_fields(note: &PrivacyNoteV2, spend_commitment: Fr) -> [Fr; 8] {
    let values = note_field_values(note);
    [
        domain_field(DOMAIN_NOTE),
        values[0],
        values[1],
        values[2],
        values[3],
        spend_commitment,
        values[5],
        values[6],
    ]
}

fn enforce_type_and_value_balance(
    tx_type: &FpVar<Fr>,
    input_count: &FpVar<Fr>,
    transparent_input: &FpVar<Fr>,
    transparent_output: &FpVar<Fr>,
    fee: &FpVar<Fr>,
    input_amounts: &[(Boolean<Fr>, FpVar<Fr>)],
    output_amounts: &[(Boolean<Fr>, FpVar<Fr>)],
) -> Result<(), SynthesisError> {
    let shield = tx_type.is_eq(&FpVar::constant(Fr::from(TxType::ShieldTransfer as u16)))?;
    let shielded = tx_type.is_eq(&FpVar::constant(Fr::from(TxType::ShieldedTransfer as u16)))?;
    let unshield = tx_type.is_eq(&FpVar::constant(Fr::from(TxType::UnshieldTransfer as u16)))?;
    let type_sum =
        FpVar::from(shield.clone()) + FpVar::from(shielded.clone()) + FpVar::from(unshield.clone());
    type_sum.enforce_equal(&FpVar::constant(Fr::one()))?;

    let input_sum = input_amounts
        .iter()
        .map(|(active, amount)| FpVar::from(active.clone()) * amount)
        .sum::<FpVar<Fr>>();
    let output_sum = output_amounts
        .iter()
        .map(|(active, amount)| FpVar::from(active.clone()) * amount)
        .sum::<FpVar<Fr>>();

    enforce_boolean_implies(&shield, input_count.is_eq(&FpVar::zero())?)?;
    enforce_boolean_implies(&shield, transparent_output.is_eq(&FpVar::zero())?)?;
    enforce_boolean_implies(&shield, transparent_input.is_eq(&output_sum)?)?;

    enforce_boolean_implies(&shielded, transparent_input.is_eq(&FpVar::zero())?)?;
    enforce_boolean_implies(&shielded, transparent_output.is_eq(&FpVar::zero())?)?;
    enforce_boolean_implies(&shielded, input_sum.is_eq(&(output_sum.clone() + fee))?)?;

    enforce_boolean_implies(&unshield, transparent_input.is_eq(&FpVar::zero())?)?;
    enforce_boolean_implies(
        &unshield,
        input_sum.is_eq(&(output_sum + transparent_output + fee))?,
    )?;
    Ok(())
}

fn enforce_boolean_implies(
    condition: &Boolean<Fr>,
    result: Boolean<Fr>,
) -> Result<(), SynthesisError> {
    (condition & &(!result)).enforce_equal(&Boolean::FALSE)
}

fn allocate_active_slots(
    cs: ConstraintSystemRef<Fr>,
    count: &FpVar<Fr>,
    count_value: u64,
    max: usize,
) -> Result<Vec<Boolean<Fr>>, SynthesisError> {
    let mut active = Vec::with_capacity(max);
    for index in 0..max {
        active.push(Boolean::new_witness(cs.clone(), || {
            Ok(index < count_value as usize)
        })?);
    }
    for pair in active.windows(2) {
        ((pair[1].clone()) & &(!pair[0].clone())).enforce_equal(&Boolean::FALSE)?;
    }
    let sum = active.iter().cloned().map(FpVar::from).sum::<FpVar<Fr>>();
    sum.enforce_equal(count)?;
    Ok(active)
}

fn enforce_conditional_equal(
    active: &Boolean<Fr>,
    left: &FpVar<Fr>,
    right: &FpVar<Fr>,
) -> Result<(), SynthesisError> {
    active.select(left, right)?.enforce_equal(right)
}

fn enforce_zero_if_inactive(active: &Boolean<Fr>, value: &FpVar<Fr>) -> Result<(), SynthesisError> {
    let inactive = !active;
    inactive
        .select(value, &FpVar::zero())?
        .enforce_equal(&FpVar::zero())
}

fn enforce_zero_if_inactive_bool(
    active: &Boolean<Fr>,
    value: &Boolean<Fr>,
) -> Result<(), SynthesisError> {
    let inactive = !active;
    inactive
        .select(value, &Boolean::FALSE)?
        .enforce_equal(&Boolean::FALSE)
}

fn enforce_nonzero_if_active(
    active: &Boolean<Fr>,
    value: &FpVar<Fr>,
) -> Result<(), SynthesisError> {
    let is_zero = value.is_eq(&FpVar::zero())?;
    (active & &is_zero).enforce_equal(&Boolean::FALSE)
}

fn poseidon_hash(fields: &[Fr]) -> Fr {
    let parameters = privacy_circuit_poseidon_parameters();
    let mut sponge = PoseidonSponge::<Fr>::new(&parameters);
    sponge.absorb(&fields);
    sponge.squeeze_field_elements::<Fr>(1)[0]
}

fn poseidon_hash_var(fields: &[FpVar<Fr>]) -> Result<FpVar<Fr>, SynthesisError> {
    let cs = fields
        .iter()
        .map(|field| field.cs())
        .find(|candidate| !candidate.is_none())
        .unwrap_or(ConstraintSystemRef::None);
    if cs.is_none() {
        return Ok(FpVar::constant(poseidon_hash(
            &fields
                .iter()
                .map(|field| field.value())
                .collect::<Result<Vec<_>, _>>()?,
        )));
    }
    let parameters = privacy_circuit_poseidon_parameters();
    let mut sponge = PoseidonSpongeVar::new(cs, &parameters);
    sponge.absorb(&fields.to_vec())?;
    Ok(sponge.squeeze_field_elements(1)?[0].clone())
}

fn privacy_circuit_poseidon_parameters() -> PoseidonConfig<Fr> {
    static PARAMETERS: OnceLock<PoseidonConfig<Fr>> = OnceLock::new();
    PARAMETERS
        .get_or_init(|| {
            let (ark, mds) =
                find_poseidon_ark_and_mds::<Fr>(Fr::MODULUS_BIT_SIZE as u64, 2, 8, 57, 0);
            PoseidonConfig {
                full_rounds: 8,
                partial_rounds: 57,
                alpha: 5,
                ark,
                mds,
                rate: 2,
                capacity: 1,
            }
        })
        .clone()
}

fn empty_subtree_roots() -> [Fr; PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH + 1] {
    let mut roots = [Fr::zero(); PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH + 1];
    roots[0] = poseidon_hash(&[domain_field(DOMAIN_EMPTY_LEAF)]);
    for depth in 0..PRIVACY_SPEND_OUTPUT_V1_MERKLE_DEPTH {
        roots[depth + 1] =
            poseidon_hash(&[domain_field(DOMAIN_MERKLE_NODE), roots[depth], roots[depth]]);
    }
    roots
}

fn domain_field(domain: &[u8]) -> Fr {
    Fr::from_le_bytes_mod_order(domain)
}

fn amount_field(amount: Amount) -> Fr {
    Fr::from_le_bytes_mod_order(&amount.to_le_bytes())
}

fn bytes_to_two_fields(bytes: &[u8; 32]) -> [Fr; 2] {
    [
        Fr::from_le_bytes_mod_order(&bytes[..16]),
        Fr::from_le_bytes_mod_order(&bytes[16..]),
    ]
}

fn hash_to_field_lossy(hash: &NulsHash) -> Fr {
    Fr::from_le_bytes_mod_order(hash.as_bytes())
}

fn field_to_nuls_hash(value: Fr) -> NulsHash {
    let mut bytes = [0u8; NulsHash::LENGTH];
    let canonical = value.into_bigint().to_bytes_le();
    bytes[..canonical.len()].copy_from_slice(&canonical);
    NulsHash::from_bytes(bytes)
}

fn nuls_hash_to_field(hash: &NulsHash) -> Result<Fr, TransactionError> {
    if hash.as_bytes()[32..].iter().any(|byte| *byte != 0) {
        return Err(TransactionError::InvalidPrivacy(
            "formal privacy circuit hash is not a canonical field encoding".to_owned(),
        ));
    }
    let field = Fr::from_le_bytes_mod_order(&hash.as_bytes()[..32]);
    let canonical = field.into_bigint().to_bytes_le();
    if canonical.as_slice() != &hash.as_bytes()[..32] {
        return Err(TransactionError::InvalidPrivacy(
            "formal privacy circuit hash is not canonically encoded".to_owned(),
        ));
    }
    Ok(field)
}

fn decode_hex(input: &str) -> Result<Vec<u8>, TransactionError> {
    let compact = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    if !compact.len().is_multiple_of(2) {
        return Err(TransactionError::InvalidPrivacy(
            "fixed privacy VK hex has odd length".to_owned(),
        ));
    }
    let mut bytes = Vec::with_capacity(compact.len() / 2);
    for pair in compact.chunks_exact(2) {
        let high = hex_value(pair[0]).ok_or_else(|| {
            TransactionError::InvalidPrivacy(
                "fixed privacy VK hex contains invalid data".to_owned(),
            )
        })?;
        let low = hex_value(pair[1]).ok_or_else(|| {
            TransactionError::InvalidPrivacy(
                "fixed privacy VK hex contains invalid data".to_owned(),
            )
        })?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
    use ark_serialize::CanonicalSerialize;
    use ark_std::rand::{rngs::StdRng, SeedableRng};
    use nuls_core::{Address, AddressType, ChainId, CryptoSuite};

    fn output_fixture() -> (
        PrivacyTransferData,
        PrivacySpendOutputWitnessBundle,
        PrivacyNoteV2,
    ) {
        let spending_key = [7u8; 32];
        let note = PrivacyNoteV2 {
            amount: 10,
            asset_chain_id: 1,
            asset_id: 1,
            recipient_viewing_key: vec![1, 2, 3, 4],
            spending_key_commitment: privacy_circuit_spending_key_commitment(&spending_key),
            randomness: [9u8; 32],
        };
        let output = super::super::ShieldedOutput {
            commitment: privacy_circuit_note_commitment(&note).unwrap(),
            encrypted_note: vec![1],
        };
        let data = PrivacyTransferData {
            inputs: Vec::new(),
            outputs: vec![output],
            transparent_input: 10,
            transparent_output: 0,
            fee: 1,
            proof: super::super::PrivacyProof::spend_output_v1(Vec::new()),
        };
        let witness = PrivacySpendOutputWitnessBundle {
            inputs: Vec::new(),
            outputs: vec![PrivacySpendOutputWitness { note: note.clone() }],
        };
        (data, witness, note)
    }

    #[test]
    fn amount_range_accepts_u128_boundaries_and_rejects_out_of_range_fields() {
        for (value, valid) in [
            (Fr::zero(), true),
            (Fr::one(), true),
            (amount_field(u128::MAX), true),
            (amount_field(u128::MAX) + Fr::one(), false),
            (-Fr::one(), false),
        ] {
            let cs = ConstraintSystem::<Fr>::new_ref();
            let amount = FpVar::new_witness(cs.clone(), || Ok(value)).unwrap();
            enforce_amount_range(&amount).unwrap();
            assert_eq!(cs.is_satisfied().unwrap(), valid);
        }
    }

    #[test]
    fn spend_authorization_constraints_bind_context_to_input_secret() {
        let (_, _, note) = output_fixture();
        let commitment = privacy_circuit_note_commitment(&note).unwrap();
        let path = privacy_circuit_merkle_path_from_commitments(&[commitment], 0).unwrap();
        let root = privacy_circuit_merkle_root_from_commitments([commitment]);
        assert!(privacy_circuit_verify_merkle_path(&commitment, 0, &root, &path).unwrap());
        let mut output_note = note.clone();
        output_note.randomness = [10u8; 32];
        let data = PrivacyTransferData {
            inputs: vec![super::super::ShieldedInput::from_note_for_spend_output_v1(
                &note, &[7; 32], root,
            )
            .unwrap()],
            outputs: vec![super::super::ShieldedOutput {
                commitment: privacy_circuit_note_commitment(&output_note).unwrap(),
                encrypted_note: vec![1],
            }],
            transparent_input: 0,
            transparent_output: 0,
            fee: 0,
            proof: super::super::PrivacyProof::spend_output_v1(Vec::new()),
        };
        let circuit = PrivacySpendOutputCircuit::for_witness_with_context(
            TxType::ShieldedTransfer,
            1,
            Fr::from(100u64),
            &data,
            PrivacySpendOutputWitnessBundle {
                inputs: vec![PrivacySpendInputWitness {
                    note,
                    spending_key: [7; 32],
                    merkle_path: path,
                }],
                outputs: vec![PrivacySpendOutputWitness { note: output_note }],
            },
        )
        .unwrap();
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.clone().generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
        let mut changed = circuit;
        changed.public_inputs.as_mut().unwrap()[0] = Fr::from(101u64);
        changed.context_witness = Some(Fr::from(101u64));
        let cs = ConstraintSystem::<Fr>::new_ref();
        changed.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }

    #[test]
    #[ignore = "one-time checked-in VK generation helper"]
    fn print_fixed_vk_hex() {
        let mut public_inputs = vec![Fr::zero(); PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS];
        public_inputs[0] = Fr::from(PRIVACY_CIRCUIT_VERSION);
        public_inputs[1] = Fr::from(1u64);
        public_inputs[2] = Fr::from(TxType::ShieldTransfer as u16);
        let circuit = PrivacySpendOutputCircuit::setup(public_inputs);
        let mut rng = StdRng::seed_from_u64(0x4e55_4c53_5a4b_5631);
        let (_, verifying_key) =
            Groth16::<ark_bls12_381::Bls12_381>::circuit_specific_setup(circuit, &mut rng)
                .expect("fixed privacy circuit setup");
        let mut bytes = Vec::new();
        verifying_key
            .serialize_compressed(&mut bytes)
            .expect("serialize fixed privacy VK");
        println!(
            "{}",
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
    }

    #[test]
    fn fixed_vk_is_canonical_and_pinned() {
        let bytes = privacy_spend_output_v1_verifying_key_bytes();
        assert!(bytes.len() > 100);
        let mut reader = bytes;
        let verifying_key =
            VerifyingKey::<ark_bls12_381::Bls12_381>::deserialize_compressed(&mut reader)
                .expect("checked-in fixed privacy VK must decode");
        assert!(
            reader.is_empty(),
            "fixed privacy VK must consume its entire encoding"
        );
        let mut canonical = Vec::new();
        verifying_key.serialize_compressed(&mut canonical).unwrap();
        assert_eq!(
            canonical, bytes,
            "fixed privacy VK must use canonical encoding"
        );
        assert_eq!(
            privacy_spend_output_v1_verifying_key_hash(),
            NulsHash::digest(bytes)
        );
    }

    #[test]
    fn spend_output_constraints_bind_output_and_value_balance() {
        let (data, witness, note) = output_fixture();
        let circuit =
            PrivacySpendOutputCircuit::for_witness(TxType::ShieldTransfer, &data, witness).unwrap();
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.clone().generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());

        let mut tampered_note = note;
        tampered_note.amount = 11;
        let public_inputs =
            privacy_spend_output_v1_public_inputs(TxType::ShieldTransfer, &data).unwrap();
        let mut outputs = vec![None; PRIVACY_SPEND_OUTPUT_V1_MAX_OUTPUTS];
        outputs[0] = Some(PrivacySpendOutputWitness {
            note: tampered_note,
        });
        let tampered = PrivacySpendOutputCircuit {
            public_inputs: Some(public_inputs),
            context_witness: Some(Fr::from(PRIVACY_CIRCUIT_VERSION)),
            inputs: vec![None; PRIVACY_SPEND_OUTPUT_V1_MAX_INPUTS],
            outputs,
        };
        let tampered_cs = ConstraintSystem::<Fr>::new_ref();
        tampered.generate_constraints(tampered_cs.clone()).unwrap();
        assert!(!tampered_cs.is_satisfied().unwrap());

        let mut tampered_context = circuit;
        tampered_context.public_inputs.as_mut().unwrap()[0] += Fr::one();
        let tampered_context_cs = ConstraintSystem::<Fr>::new_ref();
        tampered_context
            .generate_constraints(tampered_context_cs.clone())
            .unwrap();
        assert!(!tampered_context_cs.is_satisfied().unwrap());
    }

    #[test]
    fn formal_witness_rejects_non_native_asset_notes() {
        let (mut data, mut witness, mut note) = output_fixture();
        note.asset_id = PRIVACY_NATIVE_ASSET_ID + 1;
        data.outputs[0].commitment = privacy_circuit_note_commitment(&note).unwrap();
        witness.outputs[0].note = note;

        let result = PrivacySpendOutputCircuit::for_witness_with_context(
            TxType::ShieldTransfer,
            1,
            Fr::from(PRIVACY_CIRCUIT_VERSION),
            &data,
            witness,
        );
        assert!(matches!(
            result,
            Err(TransactionError::InvalidPrivacy(message)) if message.contains("native asset")
        ));
    }

    #[test]
    #[ignore = "deterministic Groth16 setup and proving regression"]
    fn fixed_vk_accepts_real_spend_output_proof_and_rejects_tampering() {
        let (fixture_data, witness, _) = output_fixture();
        let chain_id = ChainId::new(1).unwrap();
        let sender = Address::from_public_key(
            chain_id,
            AddressType::External,
            CryptoSuite::Ed25519,
            b"privacy-formal-test-sender",
        );
        let transaction = Transaction::shield_transfer(
            chain_id,
            sender,
            fixture_data.transparent_input,
            fixture_data.fee,
            fixture_data.outputs[0].clone(),
            0,
            42,
        )
        .unwrap();
        let data = transaction.privacy_transfer_data().unwrap();
        let setup_public = {
            let mut public = vec![Fr::zero(); PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS];
            public[0] = Fr::from(PRIVACY_CIRCUIT_VERSION);
            public[1] = Fr::from(chain_id.get() as u64);
            public[2] = Fr::from(transaction.tx_type as u16);
            public
        };
        let mut setup_rng = StdRng::seed_from_u64(0x4e55_4c53_5a4b_5631);
        let (proving_key, verifying_key) =
            Groth16::<ark_bls12_381::Bls12_381>::circuit_specific_setup(
                PrivacySpendOutputCircuit::setup(setup_public),
                &mut setup_rng,
            )
            .expect("deterministic privacy circuit setup");
        let mut vk_bytes = Vec::new();
        verifying_key.serialize_compressed(&mut vk_bytes).unwrap();
        assert_eq!(
            NulsHash::digest(&vk_bytes),
            privacy_spend_output_v1_verifying_key_hash()
        );

        let mut proving_key_bytes = Vec::new();
        proving_key
            .serialize_compressed(&mut proving_key_bytes)
            .unwrap();
        let mut prove_rng = StdRng::seed_from_u64(0x5052_4f56_3131_0001);
        let proof = prove_privacy_spend_output_v1_for_transaction(
            &proving_key_bytes,
            &transaction,
            witness,
            &mut prove_rng,
        )
        .unwrap();
        let public_inputs =
            privacy_spend_output_v1_public_inputs_for_transaction(&transaction, &data).unwrap();
        verify_privacy_spend_output_v1_proof(&proof, &public_inputs).unwrap();
        let mut tampered = proof.clone();
        tampered[0] ^= 1;
        assert!(verify_privacy_spend_output_v1_proof(&tampered, &public_inputs).is_err());

        let mut proof_with_trailing_bytes = proof;
        proof_with_trailing_bytes.push(0);
        assert!(matches!(
            verify_privacy_spend_output_v1_proof(&proof_with_trailing_bytes, &public_inputs),
            Err(TransactionError::InvalidPrivacy(message)) if message.contains("trailing bytes")
        ));
    }
}
