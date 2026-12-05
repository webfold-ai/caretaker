//! `m1-vsock-bridge <uds-path> <host:port>`: relay a Firecracker guest-initiated vsock UDS (`<uds_path>_<port>`) to a TCP
//! target (caretaker). Used by `m1-vsock-bridge@<job>.service` for VMs started outside lore-runner; lore-runner runs the
//! same code in-process.
#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [uds, target] = a.as_slice() else {
        eprintln!("usage: m1-vsock-bridge <uds-path> <host:port>");
        std::process::exit(2);
    };
    if let Err(e) = executor_microvm::bridge::serve(uds.into(), target.clone()).await {
        eprintln!("m1-vsock-bridge: {e}");
        std::process::exit(1);
    }
}
