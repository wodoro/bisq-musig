//! The examples of `README.md`, run as written there, so that the README stays true.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use bdk_wallet::bitcoin::Amount;
use testenv::{Config, TestEnv, TestEnvBuilder, procs};

/// The bound of each test ([`procs::Watchdog::for_test`]).
const TEST_BOUND: Duration = Duration::from_secs(600);

#[test]
fn basic_usage() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // Create environment (automatically downloads executables)
    let mut env = TestEnv::new()?;
    env.mine_block()?;

    // Create and fund an address
    let address = env.new_address()?;
    let txid = env.fund_address(&address, Amount::from_sat(100_000))?;

    // Wait until bitcoind and electrs know the transaction, then confirm it
    env.wait_for_tx(txid)?;
    env.mine_block()?;
    env.wait_for_block()?;

    println!("Transaction confirmed: {txid}");
    Ok(())
}

#[test]
fn node_only_usage() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // Only bitcoind, for tests that talk to the node alone
    let mut env = TestEnv::node_only()?;
    let fork_point = env.best_block_hash()?;
    env.mine_blocks(2)?;

    // Replace the last two blocks by three empty ones in one step
    env.reorg_onto_empty_blocks(fork_point, 3)?;
    Ok(())
}

#[test]
fn custom_configuration_usage() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // Create custom configuration
    let mut config = Config::default();

    // Customize bitcoind settings
    config.bitcoind.args.push("-maxmempool=100");

    // Bound the wait_for_* methods differently
    config.timeout = Duration::from_secs(10);

    // Customize electrsd settings
    // config.electrsd.view_stderr = true;  // Uncomment to see electrsd logs

    // Create environment with custom configuration
    let mut env = TestEnv::new_with_conf(config)?;

    env.mine_blocks(5)?;
    Ok(())
}

#[test]
fn the_readme_examples_are_the_ones_run_here() {
    // Each rust block of README.md, line for line in a test of this file, but for the
    // explorer's, which needs podman, and a line naming a placeholder path.
    let significant = |text: &'static str| -> Vec<&'static str> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.contains("/path/to/"))
            .collect()
    };
    let tests = significant(include_str!("readme_examples.rs"));
    let mut checked = 0;
    for block in include_str!("../README.md")
        .split("```rust,ignore\n")
        .skip(1)
    {
        let block = block.split("```").next().unwrap_or_default();
        if block.contains("start_explorer_in_container") {
            continue;
        }
        let lines = significant(block);
        assert!(
            tests
                .windows(lines.len())
                .any(|run| run == lines.as_slice()),
            "a README example that no test here runs as written:\n{block}"
        );
        checked += 1;
    }
    assert_eq!(checked, 4, "the README's tested examples");
}

#[test]
fn builder_usage() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let dir = tempfile::tempdir()?;
    let data_dir: PathBuf = dir.path().join("data");
    let env = TestEnvBuilder::new(Some("bitcoin".to_owned()))
        .with_data_dir(Some(data_dir))
        .build()?;
    assert_eq!(env.bitcoin_rpc_password(), "bitcoin");
    Ok(())
}
