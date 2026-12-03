//! zkvm-bus on ZisK's zkVM: [`Zisk`] runs the guest in `../guest` in ZisK's
//! emulator, for the tests and benchmarks of `zkvm-bus-harness`.
//! Execution only: nothing is proven.

use zisk_sdk::{GuestProgram, ProfilingMode, RunOptions, SdkError, ZiskStdin, load_program};
use zkvm_bus_harness::{Run, Zkvm};

/// The guest, built by `build.rs`.
pub static PROGRAM: GuestProgram = load_program!("zkvm-bus-zisk-guest");

/// Whether `build.rs` built the guest (it needs ZisK's toolchain).
pub const GUEST_BUILT: bool = !cfg!(zisk_skip_guest_build);

/// ZisK, running the guest profiled (for its cost), printing nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Zisk;

impl Zkvm for Zisk {
    const NAME: &'static str = "ZisK";
    type Error = SdkError;

    fn run(&self, command: u8, pair: u8, n: u64) -> Result<Run, SdkError> {
        let stdin = ZiskStdin::new();
        stdin.write(&(command, pair, n));
        let options = RunOptions::default()
            .profiling(ProfilingMode::Inline)
            .print(false);
        let out = zisk_sdk::run(&PROGRAM, stdin, options)?;
        let mut output = [0; 32];
        out.get_public_values_slice(&mut output);
        Ok(Run {
            steps: out.get_execution_steps(),
            cost: out.profile().map(|profile| profile.cost.total),
            output,
        })
    }
}
