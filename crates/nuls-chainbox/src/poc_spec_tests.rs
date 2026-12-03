#[test]
fn poc_genesis_render_binds_real_allocations_policy_and_slot_origin() {
    let mut spec = valid_spec();
    spec.consensus.genesis = ConsensusKind::Poc;
    spec.economics.issuance.mode = IssuanceMode::Inflationary;
    spec.economics.issuance.max_supply_na = None;
    spec.economics.issuance.block_reward_per_period_na = "1000".to_owned();
    let owner = Address::from_public_key_hash(
        ChainId::new(spec.chain.chain_id).unwrap(),
        AddressType::External,
        CryptoSuite::PqHigh,
        [20; NulsHash::LENGTH],
    );
    spec.economics.issuance.initial_supply_na = "100000000000000000".to_owned();
    spec.economics.genesis_allocations = vec![GenesisAllocationSpec {
        address: hex_lower(owner.as_bytes()),
        amount_na: spec.economics.issuance.initial_supply_na.clone(),
        label: None,
    }];
    bind_valid_poc_genesis(&mut spec);
    let first = spec.poc_genesis_commitment().unwrap();
    let rendered = spec.render_node_config().unwrap();
    let parsed: toml::Value = toml::from_str(&rendered).unwrap();
    assert_eq!(
        parsed["global"]["genesis_commitment"].as_str().unwrap(),
        first
    );
    assert_eq!(
        parsed["consensus"]["poc"]["genesis"]["start_time"].as_integer(),
        Some(100)
    );
    assert_eq!(
        parsed["consensus"]["poc"]["genesis"]["allocations"][0]["amount"].as_str(),
        Some("100000000000000000")
    );
    assert_eq!(
        parsed["consensus"]["poc"]["genesis"]["validators"][0].as_str(),
        Some(
            spec.economics
                .consensus
                .poc
                .genesis
                .as_ref()
                .unwrap()
                .validators[0]
                .as_str()
        )
    );
    spec.economics
        .consensus
        .poc
        .genesis
        .as_mut()
        .unwrap()
        .start_time += 1;
    assert_ne!(spec.poc_genesis_commitment().unwrap(), first);
    assert!(spec
        .render_node_config()
        .unwrap_err()
        .to_string()
        .contains("commitment mismatch"));
}

#[test]
fn poc_render_rejects_unfunded_or_missing_authority_and_supply_mismatch() {
    let mut spec = valid_spec();
    spec.consensus.genesis = ConsensusKind::Poc;
    assert!(spec
        .render_node_config()
        .unwrap_err()
        .to_string()
        .contains("explicit genesis"));
    bind_valid_poc_genesis(&mut spec);
    spec.economics.issuance.initial_supply_na = "1".to_owned();
    spec.economics.issuance.mode = IssuanceMode::Inflationary;
    spec.economics.issuance.block_reward_per_period_na = "1000".to_owned();
    spec.economics.issuance.max_supply_na = None;
    assert!(spec
        .poc_genesis_commitment()
        .unwrap_err()
        .to_string()
        .contains("initial supply"));
    spec.economics.issuance.initial_supply_na = "0".to_owned();
    spec.economics
        .consensus
        .poc
        .genesis
        .as_mut()
        .unwrap()
        .validators
        .clear();
    assert!(spec.poc_genesis_commitment().is_err());
}
