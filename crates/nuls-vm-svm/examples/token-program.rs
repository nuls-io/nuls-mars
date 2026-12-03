use nuls_vm_svm::token_program_bytecode;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    let bytecode = token_program_bytecode().expect("token program assembly should succeed");
    println!("{}", hex(&bytecode));
}
