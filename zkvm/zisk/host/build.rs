// Compiles the guest to a ZisK ELF, embedded by `load_program!`. Skipped
// (with an empty program) without ZisK's toolchain or with SKIP_GUEST_BUILD.
fn main() {
    zisk_sdk::build_program("../guest");
}
