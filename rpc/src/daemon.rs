//! The `musigd.Daemon` service (ADR-0009 D5) and the one place that puts the daemon's services
//! behind the authentication layer, so that musigd and the tests serve the same wiring.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bdk_wallet::bitcoin::Network;
use tokio::net::TcpListener;
use tonic::service::interceptor::InterceptorLayer;
use tonic::transport::Server;
use tonic::transport::server::TcpIncoming;
use tonic::{Request, Response, Result};
use tracing::{debug, instrument};

use crate::auth::{AuthInterceptor, AuthToken, InstanceId};
use crate::bmp_wallet_service::{BmpWalletImpl, BmpWalletServer, BmpWalletService};
use crate::pb::musigd::daemon_server::{self, DaemonServer};
use crate::pb::musigd::{GetInfoRequest, GetInfoResponse, Network as NetworkProto, Readiness};
use crate::server::{MusigImpl, MusigServer, WalletImpl, WalletServer, trades_allowed_on};
use crate::trade_wallet::TradeWallet;

/// The daemon API version (ADR-0009 D5): the major changes on a breaking proto change, the minor
/// on an addition, including a new error reason, and on a behaviour that a client has to require.
pub const API_MAJOR: u32 = 1;
/// Minor 1: the limit of a custom payout signature and the `unsettled` status (`daemon.proto`).
pub const API_MINOR: u32 = 1;

/// The bisq2 `MuSigProtocol.VERSION` values this daemon trades with.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2.0.0"];

/// The source commit, if the build recorded one in `MUSIGD_COMMIT` (a release build does).
const DAEMON_COMMIT: Option<&str> = option_env!("MUSIGD_COMMIT");

/// The daemon wallet as `GetInfo` sees it.
pub struct DaemonWallet {
    pub service: Arc<dyn BmpWalletService + Send + Sync>,
    pub trade_wallet: Arc<dyn TradeWallet>,
}

pub struct DaemonImpl {
    network: Network,
    instance_id: InstanceId,
    wallet: Option<DaemonWallet>,
}

impl DaemonImpl {
    /// `network` is the trade wallet's (`--wallet-network`), also without a wallet configured.
    pub const fn new(
        network: Network,
        instance_id: InstanceId,
        wallet: Option<DaemonWallet>,
    ) -> Self {
        Self {
            network,
            instance_id,
            wallet,
        }
    }

    fn info(&self) -> GetInfoResponse {
        let readiness = self
            .wallet
            .as_ref()
            .map_or_else(Readiness::default, |wallet| Readiness {
                trade_wallet_configured: true,
                wallet_open: wallet.service.is_open(),
                chain_synced: wallet.trade_wallet.tip_height().is_some(),
                trades_allowed: trades_allowed_on(self.network),
            });
        GetInfoResponse {
            api_major: API_MAJOR,
            api_minor: API_MINOR,
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            daemon_commit: DAEMON_COMMIT.unwrap_or_default().to_owned(),
            network: network_proto(self.network).into(),
            supported_protocol_versions: SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .map(|&v| v.to_owned())
                .collect(),
            instance_id: self.instance_id.as_bytes().to_vec(),
            readiness: Some(readiness),
        }
    }
}

#[tonic::async_trait]
impl daemon_server::Daemon for DaemonImpl {
    /// Not logged through the JSON request log: the response carries the instance id, which only
    /// a reader of the cookie should learn.
    #[instrument(skip_all)]
    async fn get_info(
        &self,
        _request: Request<GetInfoRequest>,
    ) -> Result<Response<GetInfoResponse>> {
        debug!("Got a GetInfo request.");
        Ok(Response::new(self.info()))
    }
}

pub const fn network_proto(network: Network) -> NetworkProto {
    match network {
        Network::Bitcoin => NetworkProto::Mainnet,
        Network::Testnet => NetworkProto::Testnet3,
        Network::Testnet4 => NetworkProto::Testnet4,
        Network::Signet => NetworkProto::Signet,
        Network::Regtest => NetworkProto::Regtest,
    }
}

/// The services one daemon serves. Production musigd serves `musigrpc.Musig`, `musigd.Daemon`
/// and, with a wallet, `wallet.Wallet`; the legacy `walletrpc.Wallet` only on a developer flag
/// (ADR-0009 D6). `BmpProtocolService` is never served.
pub struct Services {
    pub musig: MusigImpl,
    pub daemon: DaemonImpl,
    pub wallet: Option<BmpWalletImpl>,
    pub legacy_wallet: Option<WalletImpl>,
}

/// How long a connection may stay silent before the server sends it an HTTP/2 PING, and how long
/// it then waits for the answer before it closes the connection. A client gone with no FIN and
/// no reset, as behind a tunnel whose far end died, is so closed about 20 s after its last frame,
/// which drops the calls waiting on it, a payment waiting for a lock among them. No builder-wide
/// request timeout: it would cut a handler at any await, also after a payment was recorded.
pub(crate) const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub(crate) const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// The server of [`serve`], with HTTP/2 keepalive pings every `interval` that close a connection
/// whose answer does not come within `timeout`.
pub(crate) fn server_builder(interval: Duration, timeout: Duration) -> Server {
    Server::builder()
        .http2_keepalive_interval(Some(interval))
        .http2_keepalive_timeout(Some(timeout))
}

/// Serves `services` on `listener` until `shutdown` resolves. Every call of every service passes
/// the token check first.
///
/// # Errors
/// If the transport fails.
pub async fn serve(
    listener: TcpListener,
    token: AuthToken,
    services: Services,
    shutdown: impl Future<Output = ()>,
) -> Result<(), tonic::transport::Error> {
    server_builder(KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT)
        .layer(InterceptorLayer::new(AuthInterceptor::new(token)))
        .add_service(MusigServer::new(services.musig))
        .add_service(DaemonServer::new(services.daemon))
        .add_optional_service(services.wallet.map(BmpWalletServer::new))
        .add_optional_service(services.legacy_wallet.map(WalletServer::new))
        .serve_with_incoming_shutdown(TcpIncoming::from(listener), shutdown)
        .await
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;
    use tonic::Code;
    use tonic::transport::Channel;

    use super::*;
    use crate::auth::BearerAuth;
    use crate::bmp_wallet_service::BMPWalletServiceImpl;
    use crate::error::{self, Reason};
    use crate::pb::bmp_protocol::InitializeRequest;
    use crate::pb::bmp_protocol::bmp_protocol_service_client::BmpProtocolServiceClient;
    use crate::pb::musigd::daemon_client::DaemonClient;
    use crate::pb::musigrpc::musig_client::MusigClient;
    use crate::pb::musigrpc::{AbortTradeSetupRequest, PubKeySharesRequest};
    use crate::pb::walletrpc::WalletBalanceRequest;
    use crate::pb::walletrpc::wallet_client::WalletClient;

    type Wallet = BMPWalletServiceImpl<chain::CBFScanner>;

    async fn start(
        services: Services,
        token: &AuthToken,
    ) -> (Channel, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = token.clone();
        let server = tokio::spawn(async move {
            serve(listener, token, services, std::future::pending())
                .await
                .unwrap();
        });
        let channel = Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        (channel, server)
    }

    fn services(wallet: Option<Arc<Wallet>>, instance_id: InstanceId) -> Services {
        let daemon_wallet = wallet.as_ref().map(|w| DaemonWallet {
            service: Arc::clone(w) as _,
            trade_wallet: Arc::clone(w) as _,
        });
        Services {
            musig: wallet.as_ref().map_or_else(MusigImpl::default, |w| {
                MusigImpl::with_trade_wallet(Arc::clone(w) as _)
            }),
            daemon: DaemonImpl::new(Network::Regtest, instance_id, daemon_wallet),
            wallet: wallet.map(|w| BmpWalletImpl { wallet_service: w }),
            legacy_wallet: None,
        }
    }

    #[tokio::test]
    async fn get_info_reports_the_version_network_instance_and_readiness() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = Arc::new(Wallet::new(dir.path(), Network::Regtest));
        let instance_id = InstanceId::generate();
        let token = AuthToken::generate();
        let (channel, server) = start(services(Some(wallet), instance_id), &token).await;

        let info = DaemonClient::with_interceptor(channel, BearerAuth::new(&token))
            .get_info(GetInfoRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!((info.api_major, info.api_minor), (1, 1));
        assert_eq!(info.daemon_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.network(), NetworkProto::Regtest);
        assert_eq!(info.supported_protocol_versions, ["2.0.0"]);
        assert_eq!(info.instance_id, instance_id.as_bytes());
        assert_eq!(
            info.readiness,
            Some(Readiness {
                trade_wallet_configured: true,
                wallet_open: false,
                chain_synced: false,
                trades_allowed: true,
            })
        );
        server.abort();
    }

    /// RD-29: an open wallet without a chain to sync with is open but never synced (ADR-0005).
    #[tokio::test(flavor = "multi_thread")]
    async fn get_info_reports_an_open_wallet_that_has_not_synced() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = Arc::new(Wallet::new(dir.path(), Network::Regtest));
        wallet
            .open_or_create_wallet("Trade-Passw0rd")
            .await
            .unwrap();
        let info = DaemonImpl::new(
            Network::Regtest,
            InstanceId::generate(),
            Some(DaemonWallet {
                service: Arc::clone(&wallet) as _,
                trade_wallet: wallet as _,
            }),
        )
        .info();
        assert_eq!(
            info.readiness,
            Some(Readiness {
                trade_wallet_configured: true,
                wallet_open: true,
                chain_synced: false,
                trades_allowed: true,
            })
        );
    }

    #[test]
    fn get_info_without_a_wallet_reports_nothing_ready() {
        let info = DaemonImpl::new(Network::Bitcoin, InstanceId::generate(), None).info();
        assert_eq!(info.network(), NetworkProto::Mainnet);
        assert_eq!(info.readiness, Some(Readiness::default()));
    }

    /// The `/package.Service/Method` path of every method that `proto` declares.
    fn method_paths(proto: &str) -> Vec<String> {
        let (mut package, mut service) = ("", "");
        let mut paths = vec![];
        for line in proto.lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix("package ") {
                package = rest.trim_end_matches(';').trim();
            } else if let Some(rest) = line.strip_prefix("service ") {
                service = rest.trim_end_matches('{').trim();
            } else if let Some(rest) = line.strip_prefix("rpc ") {
                let method = rest
                    .split(|c: char| c == '(' || c.is_whitespace())
                    .next()
                    .unwrap_or_default();
                paths.push(format!("/{package}.{service}/{method}"));
            }
        }
        paths
    }

    /// One call of `path` with an empty message and `authorization`, answered or not.
    async fn raw_call(channel: Channel, path: &str, authorization: Option<&str>) -> Code {
        let mut grpc = tonic::client::Grpc::new(channel);
        grpc.ready().await.unwrap();
        let mut request = Request::new(());
        if let Some(header) = authorization {
            request
                .metadata_mut()
                .insert(crate::auth::AUTHORIZATION, header.parse().unwrap());
        }
        let method = tonic::codegen::http::uri::PathAndQuery::try_from(path).unwrap();
        let call = grpc.unary::<(), (), _>(request, method, tonic_prost::ProstCodec::default());
        let answer = tokio::time::timeout(Duration::from_secs(10), call)
            .await
            .unwrap_or_else(|_| panic!("{path} did not answer"));
        match answer {
            Ok(_) => Code::Ok,
            Err(status) => {
                if status.code() == Code::Unauthenticated {
                    assert_eq!(
                        error::detail(&status).map(|d| d.reason()),
                        Some(Reason::Unauthenticated)
                    );
                }
                status.code()
            }
        }
    }

    /// INV-0009-01 for every method, unary and streaming, of every service musigd can serve,
    /// read from the proto files so that a new method is covered without a change here: without
    /// the token, with another token and with the token's last byte changed, no call reaches a
    /// handler. With the token, every one of them does (so the paths are the served ones).
    #[tokio::test(flavor = "multi_thread")]
    async fn every_method_of_every_served_service_is_refused_without_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = Arc::new(Wallet::new(dir.path(), Network::Regtest));
        let token = AuthToken::generate();
        let mut services = services(Some(wallet), InstanceId::generate());
        services.legacy_wallet = Some(WalletImpl {
            wallet_service: Arc::new(crate::wallet::WalletServiceImpl::new()),
        });
        let (channel, server) = start(services, &token).await;
        let paths: Vec<String> = [
            include_str!("main/proto/rpc.proto"),
            include_str!("main/proto/daemon.proto"),
            include_str!("main/proto/bmp_wallet.proto"),
            include_str!("main/proto/wallet.proto"),
        ]
        .into_iter()
        .flat_map(method_paths)
        .collect();
        for expected in [
            "/musigrpc.Musig/PublishDepositTx",
            "/musigd.Daemon/GetInfo",
            "/wallet.Wallet/GetSeedWords",
            "/walletrpc.Wallet/RegisterConfidenceNtfn",
        ] {
            assert!(
                paths.iter().any(|p| p == expected),
                "{expected} in {paths:?}"
            );
        }

        let right = token.bearer();
        let mut last_byte = right.to_string();
        let last = last_byte.pop().unwrap();
        last_byte.push(if last == '0' { '1' } else { '0' });
        let other = AuthToken::generate().bearer();
        for path in &paths {
            for wrong in [None, Some(other.as_str()), Some(last_byte.as_str())] {
                let code = raw_call(channel.clone(), path, wrong).await;
                assert_eq!(
                    code,
                    Code::Unauthenticated,
                    "{path} with {:?}",
                    wrong.is_some()
                );
            }
            let code = raw_call(channel.clone(), path, Some(&right)).await;
            assert!(
                ![Code::Unauthenticated, Code::Unimplemented].contains(&code),
                "{path} with the token: {code:?}"
            );
        }
        server.abort();
    }

    #[test]
    fn every_network_has_its_own_proto_value() {
        let networks = [
            Network::Bitcoin,
            Network::Testnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ];
        let mut values: Vec<i32> = networks.iter().map(|&n| network_proto(n).into()).collect();
        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), networks.len());
        assert!(!values.contains(&NetworkProto::Unspecified.into()));
    }

    /// INV-0009-01 and -22: no call of any service reaches a handler without the token, and the
    /// services musigd must not serve answer UNIMPLEMENTED even with it.
    #[tokio::test]
    async fn every_service_needs_the_token_and_only_the_production_services_are_served() {
        let token = AuthToken::generate();
        let (channel, server) = start(services(None, InstanceId::generate()), &token).await;
        let unauthenticated = |status: tonic::Status| {
            assert_eq!(status.code(), Code::Unauthenticated, "{status}");
            assert_eq!(
                error::detail(&status).map(|d| d.reason()),
                Some(Reason::Unauthenticated)
            );
        };
        let init = PubKeySharesRequest {
            trade_id: "t".to_owned(),
            my_role: 0,
            fee_rate_negotiation: None,
        };

        for wrong in [None, Some(AuthToken::generate())] {
            let channel = channel.clone();
            // The setup abort releases coins: it is a trade call like the others.
            let abort = AbortTradeSetupRequest {
                trade_id: "t".to_owned(),
            };
            let aborted = match &wrong {
                None => {
                    MusigClient::new(channel.clone())
                        .abort_trade_setup(abort)
                        .await
                }
                Some(other) => {
                    MusigClient::with_interceptor(channel.clone(), BearerAuth::new(other))
                        .abort_trade_setup(abort)
                        .await
                }
            };
            unauthenticated(aborted.expect_err("no token, no abort"));
            let (musig, daemon) = match &wrong {
                None => (
                    MusigClient::new(channel.clone())
                        .init_trade(init.clone())
                        .await,
                    DaemonClient::new(channel)
                        .get_info(GetInfoRequest {})
                        .await
                        .map(drop),
                ),
                Some(other) => (
                    MusigClient::with_interceptor(channel.clone(), BearerAuth::new(other))
                        .init_trade(init.clone())
                        .await,
                    DaemonClient::with_interceptor(channel, BearerAuth::new(other))
                        .get_info(GetInfoRequest {})
                        .await
                        .map(drop),
                ),
            };
            unauthenticated(musig.expect_err("no token, no trade"));
            unauthenticated(daemon.expect_err("no token, no info"));
        }

        // With the token, the trade service answers (here: no wallet configured) ...
        let status = MusigClient::with_interceptor(channel.clone(), BearerAuth::new(&token))
            .init_trade(init)
            .await
            .expect_err("no trade wallet");
        assert_eq!(
            error::detail(&status).map(|d| d.reason()),
            Some(Reason::TradeWalletNotConfigured)
        );
        // ... and the services that musigd does not serve are not there.
        let status =
            BmpProtocolServiceClient::with_interceptor(channel.clone(), BearerAuth::new(&token))
                .initialize(InitializeRequest::default())
                .await
                .expect_err("BmpProtocolService is not served");
        assert_eq!(status.code(), Code::Unimplemented, "{status}");
        let status = WalletClient::with_interceptor(channel, BearerAuth::new(&token))
            .wallet_balance(WalletBalanceRequest {})
            .await
            .expect_err("walletrpc.Wallet is not served");
        assert_eq!(status.code(), Code::Unimplemented, "{status}");
        server.abort();
    }
}
