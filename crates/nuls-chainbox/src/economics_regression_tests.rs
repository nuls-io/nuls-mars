#[test]
fn economics_render_rejects_unexecuted_supply_and_allocation_promises() {
    let mut spec = valid_spec();
    spec.render_node_config().unwrap();
    spec.economics.issuance.initial_supply_na = "1000".to_owned();
    spec.economics.issuance.max_supply_na = Some("1000".to_owned());
    spec.economics.genesis_allocations = vec![GenesisAllocationSpec {
        address: "NULSexample".to_owned(),
        amount_na: "1000".to_owned(),
        label: None,
    }];
    spec.validate().unwrap();
    assert!(spec
        .render_node_config()
        .unwrap_err()
        .to_string()
        .contains("genesis allocations"));
    let mut fixed = valid_spec();
    fixed.economics.consensus.pbft.economic_mode = PbftEconomicMode::FixedSupply;
    fixed.economics.consensus.pbft.fixed_supply_total_na = Some("1000".to_owned());
    fixed.validate().unwrap();
    assert!(fixed
        .render_node_config()
        .unwrap_err()
        .to_string()
        .contains("fixed_supply"));
}

#[test]
fn economics_render_rejects_silent_fees_and_custom_distribution() {
    let mut spec = valid_spec();
    spec.economics.fees.minimum_transaction_fee_na = "1".to_owned();
    spec.validate().unwrap();
    assert!(spec
        .render_node_config()
        .unwrap_err()
        .to_string()
        .contains("protocol-committed"));
    spec.economics.fees.minimum_transaction_fee_na = "0".to_owned();
    spec.economics.consensus.pbft.fee_per_kb_na = "1".to_owned();
    assert!(spec
        .render_node_config()
        .unwrap_err()
        .to_string()
        .contains("fee_per_kb"));
    spec.economics.consensus.pbft.fee_per_kb_na = "0".to_owned();
    spec.economics.fees.priority_fee_producer_ratio_ppm = 500_000;
    spec.economics.fees.priority_fee_treasury_ratio_ppm = 500_000;
    spec.validate().unwrap();
    assert!(spec
        .render_node_config()
        .unwrap_err()
        .to_string()
        .contains("custom fee distribution"));
    let control = valid_spec();
    control.render_node_config().unwrap();
}

#[test]
fn economics_render_does_not_promise_inflation_on_non_issuing_consensus() {
    for consensus in [
        ConsensusKind::Pbft,
        ConsensusKind::Poc,
        ConsensusKind::Aipow,
    ] {
        let mut spec = valid_spec();
        spec.consensus.genesis = consensus;
        spec.economics.issuance.mode = IssuanceMode::Inflationary;
        spec.economics.issuance.max_supply_na = None;
        spec.economics.issuance.block_reward_per_period_na = "100".to_owned();
        if spec.consensus.genesis == ConsensusKind::Poc {
            bind_valid_poc_genesis(&mut spec);
        }
        let result = spec.render_node_config();
        if spec.consensus.genesis != ConsensusKind::Pbft {
            assert!(result.unwrap().contains("inflation_amount = \"100\""));
        } else {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("ongoing block emission"));
        }
    }
}
