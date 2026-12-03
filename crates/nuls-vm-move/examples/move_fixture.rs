use std::{env, fs, path::PathBuf};

use move_binary_format::CompiledModule;
use move_compiler::{
    compiled_unit::AnnotatedCompiledUnit,
    shared::{known_attributes::KnownAttribute, Flags, NumericalAddress},
    Compiler as MoveCompiler,
};
use nuls_vm_move::MoveVmCall;

const TOKEN_SOURCE: &str = r#"
module 0x42::Token {
    public entry fun initialize(supply: u64): u64 {
        supply
    }

    public entry fun transfer(amount: u64): u64 {
        amount
    }
}
"#;

fn compile_token_module() -> CompiledModule {
    let source_path = env::temp_dir().join(format!(
        "nuls-mars-move-fixture-{}.move",
        std::process::id()
    ));
    fs::write(&source_path, TOKEN_SOURCE).expect("write Move fixture source");
    let (_, units) = MoveCompiler::from_files(
        vec![source_path.to_string_lossy().to_string()],
        vec![],
        [(
            "std".to_owned(),
            NumericalAddress::parse_str("0x1").expect("std address"),
        )]
        .into_iter()
        .collect(),
        Flags::empty().set_skip_attribute_checks(false),
        KnownAttribute::get_all_attribute_names(),
    )
    .build_and_report()
    .expect("compile Move fixture");
    let _ = fs::remove_file(source_path);
    units
        .into_iter()
        .filter_map(|unit: AnnotatedCompiledUnit| match unit {
            AnnotatedCompiledUnit::Module(module) => Some(module.named_module.module),
            AnnotatedCompiledUnit::Script(_) => None,
        })
        .next()
        .expect("Move compiler returned a module")
}

fn write_module(output: PathBuf) {
    let module = compile_token_module();
    let mut bytes = Vec::new();
    module.serialize(&mut bytes).expect("serialize Move module");
    fs::write(output, bytes).expect("write Move module bytecode");
}

fn write_call(function: String, amount: u64, output: PathBuf) {
    let call = MoveVmCall {
        module_name: "Token".to_owned(),
        function_name: function,
        module_address: None,
        type_args: Vec::new(),
        args: vec![bcs::to_bytes(&amount).expect("encode Move u64 argument")],
    };
    fs::write(output, call.to_bytes().expect("encode Move call")).expect("write Move call input");
}

fn main() {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("module") => {
            let output = PathBuf::from(args.next().expect("module output path"));
            write_module(output);
        }
        Some("call") => {
            let function = args.next().expect("Move function name");
            let amount = args
                .next()
                .expect("Move u64 argument")
                .parse::<u64>()
                .expect("Move u64 argument must be an integer");
            let output = PathBuf::from(args.next().expect("call output path"));
            write_call(function, amount, output);
        }
        _ => {
            eprintln!("usage: move_fixture module OUTPUT | move_fixture call FUNCTION U64 OUTPUT");
            std::process::exit(2);
        }
    }
}
