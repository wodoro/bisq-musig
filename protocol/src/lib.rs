// Fixture wallets with hard-coded keys, for unit tests only.
pub mod chain_watch;
pub mod claim;
pub mod custom_payout;
pub mod fees;
#[cfg(test)]
mod mocks;
pub mod multisig;
pub mod protocol_musig_adaptor;
mod psbt;
pub mod receiver;
pub mod script_paths;
pub mod state;
mod swap;
pub mod timelocks;
pub mod transaction;

pub use psbt::MAX_ALLOWED_HALF_PSBT_INPUT_NUM;
