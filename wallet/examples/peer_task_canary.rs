//! A measurement, not a test: whether the peer tasks of a `bip157` node end once the node is
//! dropped without a shutdown while its runtime lives on. It starts a regtest node, runs a
//! `bip157` node against it on this program's runtime, drops that node and prints the regtest
//! node's inbound peers 5 s later. As a control, it first counts them after the node has run
//! for the same 5 s, so that a 0 cannot come from a count that misses a connection kept that
//! long. There is no control run on `bip157` 0.6.3, whose peer task kept its connection: the
//! crates of this branch build on 0.9.0 only. The daemon does not depend on the answer, as every
//! node of the wallet and the chain engine runs on a runtime of its own that is shut down with
//! it; the output tells whether that runtime is still needed to close the connections.
//!
//! Run: `cargo run -p wallet --example peer_task_canary`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use bdk_kyoto::TrustedPeer;
use bdk_kyoto::bip157::{Builder, Network, tokio};
use testenv::TestEnv;

const CONNECT_WAIT: Duration = Duration::from_secs(30);
const AFTER_DROP: Duration = Duration::from_secs(5);

fn main() -> anyhow::Result<()> {
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(10)?;
    let peer = SocketAddr::V4(env.p2p_socket_addr().context("bitcoind has no P2P port")?);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let (node, client) = Builder::new(Network::Regtest)
        .add_peers([TrustedPeer::from_socket_addr(peer)])
        .whitelist_only()
        .build();
    let task = runtime.spawn(node.run());
    let start = Instant::now();
    while env.inbound_peer_count()? == 0 {
        anyhow::ensure!(start.elapsed() < CONNECT_WAIT, "no connection");
        std::thread::sleep(Duration::from_millis(100));
    }
    let running = env.inbound_peer_count()?;
    std::thread::sleep(AFTER_DROP);
    let kept = env.inbound_peer_count()?;
    // Dropped, not shut down: the node's task goes, its peer tasks stay on the runtime.
    task.abort();
    drop(client);
    std::thread::sleep(AFTER_DROP);
    let after = env.inbound_peer_count()?;
    let wait = AFTER_DROP.as_secs();
    println!(
        "peer_task_canary: inbound peers {running} while the node ran, {kept} after it ran {wait} \
         s more (the control), {after} {wait} s after it was dropped without a shutdown, with its \
         runtime still running"
    );
    drop(runtime);
    Ok(())
}
