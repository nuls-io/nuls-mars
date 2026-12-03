use std::{env, fs, path::PathBuf};

fn main() {
    let output = env::args()
        .nth(1)
        .map(PathBuf::from)
        .expect("output path is required");
    let bytecode = nuls_vm_svm::token_program_bytecode().expect("token program assembles");
    fs::write(&output, bytecode).expect("token program writes");
}
