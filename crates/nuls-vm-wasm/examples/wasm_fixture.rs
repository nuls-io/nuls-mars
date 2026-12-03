use std::{env, fs, path::PathBuf};

const ECHO_MODULE: &str = r#"(module
    (import "env" "nuls_store_output" (func $store (param i32 i32)))
    (memory (export "memory") 1)
    (func (export "nuls_execute") (param $ptr i32) (param $len i32) (result i32)
        local.get $ptr
        local.get $len
        call $store
        i32.const 0)
)"#;

fn main() {
    let mut args = env::args().skip(1);
    let first = args.next().expect("WASM output path or WAT input path");
    let second = args.next();
    let (source, output) = match second {
        Some(output) => (
            fs::read_to_string(&first).expect("read WAT input"),
            PathBuf::from(output),
        ),
        None => (ECHO_MODULE.to_owned(), PathBuf::from(first)),
    };
    let bytecode = wat::parse_str(source).expect("compile WASM fixture");
    fs::write(&output, bytecode).expect("write WASM fixture");
}
