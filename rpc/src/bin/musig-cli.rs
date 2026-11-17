use std::path::PathBuf;

use bdk_wallet::bitcoin::hashes::{Hash as _, sha256d};
use bdk_wallet::serde_json;
use clap::{Parser, Subcommand};
use futures_util::StreamExt as _;
use rpc::auth::{BearerAuth, Cookie};
use rpc::pb::walletrpc::wallet_client::WalletClient;
use rpc::pb::walletrpc::{
    ConfRequest, ListUnspentRequest, NewAddressRequest, WalletBalanceRequest,
};
use tonic::Request;
use tonic::transport::Channel;

#[derive(Debug, Parser)]
#[command(version, about, long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    /// The cookie file musigd wrote into its --data-dir, which names its port and token. The
    /// daemon must run with --dev-legacy-wallet-rpc.
    #[arg(long)]
    cookie: PathBuf,
    #[command(subcommand)]
    commands: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Compute and display the wallet's current balance
    WalletBalance,
    /// Generate a new address
    NewAddress,
    /// List utxos available for spending
    ListUnspent,
    /// Receive a stream of confidence events for the given txid
    NotifyConfidence { tx_id: String },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli: Cli = Cli::parse();

    let cookie = Cookie::read(&cli.cookie)?;
    let channel = Channel::from_shared(format!("http://127.0.0.1:{}", cookie.port))?
        .connect()
        .await?;
    let mut client = WalletClient::with_interceptor(channel, BearerAuth::new(&cookie.token));

    match cli.commands {
        Commands::WalletBalance => {
            let response = client.wallet_balance(Request::new(WalletBalanceRequest {})).await?;
            drop(client);
            println!("{}", serde_json::to_string_pretty(&response.into_inner())?);
        }
        Commands::NewAddress => {
            let response = client.new_address(Request::new(NewAddressRequest {})).await?;
            drop(client);
            println!("{}", serde_json::to_string_pretty(&response.into_inner())?);
        }
        Commands::ListUnspent => {
            let response = client.list_unspent(Request::new(ListUnspentRequest {})).await?;
            drop(client);
            println!("{}", serde_json::to_string_pretty(&response.into_inner())?);
        }
        Commands::NotifyConfidence { tx_id } => {
            let tx_id = tx_id.parse::<sha256d::Hash>()?.to_byte_array().into();
            let response = client.register_confidence_ntfn(Request::new(ConfRequest { tx_id })).await?;
            drop(client);
            let mut stream = response.into_inner();
            while let Some(event_result) = stream.next().await {
                println!("{}", serde_json::to_string_pretty(&event_result?)?);
            }
        }
    }
    Ok(())
}
