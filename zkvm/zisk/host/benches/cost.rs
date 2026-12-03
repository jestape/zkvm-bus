//! Cost of every preset with every expander inside ZisK: `prove` per entry
//! and `merge` per bus, in ZisK's cost units and in steps.

use zkvm_bus_harness::cost_table;
use zkvm_bus_zisk::{GUEST_BUILT, Zisk};

fn main() {
    if !GUEST_BUILT {
        eprintln!("skipped: the guest was not built (no ZisK toolchain, or SKIP_GUEST_BUILD)");
        return;
    }
    cost_table(&Zisk);
}
