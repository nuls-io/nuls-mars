#[test]
fn production_economics_rejects_silent_nonzero_fees_and_accepts_zero_controls() {
    let mut config = pbft_rust_disk_config("/unused/economics-test.redb".to_owned(), 4);
    config.production.enabled = true;
    config.consensus.fees = Some(FeeNodeConfig {
        minimum_transaction_fee_na: Some(0),
        evm: None,
    });
    config.validate_production_economic_inputs().unwrap();
    config
        .consensus
        .fees
        .as_mut()
        .unwrap()
        .minimum_transaction_fee_na = Some(1);
    assert!(config
        .validate_production_economic_inputs()
        .unwrap_err()
        .to_string()
        .contains("protocol-committed"));
    config.production.enabled = false;
    config.validate_production_economic_inputs().unwrap();
    config.production.enabled = true;
    config.consensus.fees = None;
    config.consensus.pbft = Some(PbftNodeConfig {
        fee_per_kb: Some(1),
        ..Default::default()
    });
    assert!(config
        .validate_production_economic_inputs()
        .unwrap_err()
        .to_string()
        .contains("fee_per_kb"));
    config.consensus.pbft.as_mut().unwrap().fee_per_kb = Some(0);
    config.validate_production_economic_inputs().unwrap();
    config.consensus.pbft.as_mut().unwrap().fixed_supply_total = Some(1000);
    assert!(config
        .validate_production_economic_inputs()
        .unwrap_err()
        .to_string()
        .contains("genesis allocation"));
}

#[test]
fn production_economics_checks_profile_fee_declarations_and_fixed_supply_target() {
    let mut config = pbft_rust_disk_config("/unused/economics-profile-test.redb".to_owned(), 4);
    config.production.enabled = true;
    config
        .protocol
        .profiles
        .push(ProtocolConsensusProfileNodeConfig {
            version: "3.0.1".to_owned(),
            consensus_type: "pbft".to_owned(),
            packing_interval_secs: None,
            aipow: None,
            vm_mask: VM_MASK_EVM,
            wasm_abi_version: WASM_ABI_OUTPUT_ONLY,
            testnet_only: false,
            parameters: Some(ProtocolConsensusParameterSetNodeConfig {
                pbft: Some(PbftNodeConfig {
                    fee_per_kb: Some(1),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        });
    assert!(config
        .validate_production_economic_inputs()
        .unwrap_err()
        .to_string()
        .contains("fee_per_kb"));
    config.protocol.profiles.clear();
    let mut target = ConsensusConfig::for_type(ConsensusType::Pbft);
    target.pbft.as_mut().unwrap().economic_mode = PbftEconomicMode::FixedSupply {
        total_supply: 1000,
        fee_per_kb: 0,
    };
    assert!(config
        .validate_production_pbft(&target)
        .unwrap_err()
        .to_string()
        .contains("fixed_supply"));
}

#[test]
fn production_economics_rejects_non_issuer_inflation_in_raw_and_profile_configs() {
    for kind in ["pbft", "poc", "aipow"] {
        let mut config = NodeConfig::default();
        config.production.enabled = true;
        config.consensus.consensus_type = kind.to_owned();
        config.consensus.inflation = Some(InflationNodeConfig {
            inflation_amount: Some(1),
            ..Default::default()
        });
        let result = config.validate_production_economic_inputs();
        assert_eq!(result.is_ok(), kind != "pbft");
        config.consensus.inflation = None;
        config.validate_production_economic_inputs().unwrap();
        config
            .protocol
            .profiles
            .push(ProtocolConsensusProfileNodeConfig {
                version: "3.0.1".to_owned(),
                consensus_type: kind.to_owned(),
                packing_interval_secs: None,
                aipow: None,
                vm_mask: VM_MASK_EVM,
                wasm_abi_version: WASM_ABI_OUTPUT_ONLY,
                testnet_only: false,
                parameters: Some(ProtocolConsensusParameterSetNodeConfig {
                    inflation: Some(InflationNodeConfig {
                        inflation_amount: Some(1),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            });
        assert_eq!(
            config.validate_production_economic_inputs().is_ok(),
            kind != "pbft"
        );
    }
}
