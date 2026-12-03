use std::{collections::BTreeMap, env, fs, path::PathBuf};

use move_compiler::{
    compiled_unit::AnnotatedCompiledUnit,
    shared::{known_attributes::KnownAttribute, Flags, NumericalAddress},
    Compiler as MoveCompiler,
};

fn main() {
    let source = PathBuf::from(env::args().nth(1).expect("source path is required"));
    let output = PathBuf::from(env::args().nth(2).expect("output path is required"));
    let (_, units) = MoveCompiler::from_files(
        vec![source.to_string_lossy().to_string()],
        vec![],
        BTreeMap::<String, NumericalAddress>::new(),
        Flags::empty().set_skip_attribute_checks(false),
        KnownAttribute::get_all_attribute_names(),
    )
    .build_and_report()
    .expect("Move source compiles");
    let mut bytes = Vec::new();
    for unit in units {
        let module = match unit {
            AnnotatedCompiledUnit::Module(module) => module.named_module.module,
            AnnotatedCompiledUnit::Script(_) => panic!("test token must compile to a module"),
        };
        module
            .serialize(&mut bytes)
            .expect("Move module serializes");
    }
    fs::write(output, bytes).expect("Move bytecode writes");
}
