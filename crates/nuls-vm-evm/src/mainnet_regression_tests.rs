#[test]
fn configured_chain_id_and_block_gas_limit_are_consensus_inputs() {
    let engine = EvmVmEngine::new(VmConfig {
        default_vm_type: VmType::Evm,
        enable_evm: true,
        ..VmConfig::default()
    });
    let mut ctx = context(address(3), address(4), None);
    ctx.chain_id = 2;
    ctx.gas_limit = 50_000;
    let code = [
        0x46, 0x60, 0, 0x52, 0x45, 0x60, 32, 0x52, 0x60, 64, 0x60, 0, 0xf3,
    ];
    let output = engine.execute(&ctx, &code, &[]).unwrap().output;
    assert_eq!(output.len(), 64);
    assert_eq!(output[31], 2);
    assert_eq!(
        u64::from_be_bytes(output[56..64].try_into().unwrap()),
        nuls_core::protocol::EVM_BLOCK_GAS_LIMIT
    );
}

#[test]
fn simulation_fee_override_does_not_relax_consensus_validation() {
    let engine = EvmVmEngine::new(VmConfig {
        default_vm_type: VmType::Evm,
        enable_evm: true,
        ..VmConfig::default()
    });
    let ctx = context(address(3), address(4), None);
    let environment = EvmBlockEnvironment::from_execution_context(&ctx).unwrap();
    let code = [0x48, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3];
    assert!(engine
        .execute_transaction_detailed_with_block_environment(
            &ctx,
            &code,
            &[],
            0,
            0,
            1_000_000_000,
            0,
            None,
            0,
            100,
            [0xff; 20],
            &environment
        )
        .is_err());
    let query = engine
        .simulate_execute_transaction_detailed_with_block_environment(
            &ctx,
            &code,
            &[],
            0,
            0,
            1_000_000_000,
            0,
            None,
            0,
            100,
            [0xff; 20],
            &environment,
        )
        .unwrap();
    assert_eq!(query.execution.status, VmExecutionStatus::Success);
    assert_eq!(query.execution.output[31], 100);
}
