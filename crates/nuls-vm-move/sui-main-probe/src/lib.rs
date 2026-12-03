pub const MOVE_ON_APTOS_VM_TYPE_PATH: &str = "move_vm_runtime::move_vm::MoveVM";

pub fn move_on_aptos_vm_type_name() -> &'static str {
    core::any::type_name::<move_vm_runtime::move_vm::MoveVM>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_move_on_aptos_vm_type() {
        assert!(move_on_aptos_vm_type_name().contains(MOVE_ON_APTOS_VM_TYPE_PATH));
    }
}
