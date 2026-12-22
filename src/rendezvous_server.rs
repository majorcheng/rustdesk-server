use crate::common::*;
use crate::federation::{
    Event as FederationEvent, Federation, ForwardKind, ForwardMessage, RemoteRoute,
};
use crate::peer::*;
use crate::registration::{decide, is_rustnet_id, Incoming, RotationPayload};
use crate::seal::{self, now_ms, Reply, Seal, SealedOutput, SealedRequest, Sessions};
use crate::udp_signaling::{
    build_fetch_local_addr, build_punch_hole, build_punch_hole_response, copy_udp_candidates,
    should_force_symmetric,
};
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{TOO_FREQUENT, UUID_MISMATCH},
        *,
    },
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex},
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    RelayServers(RelayServers),
}

/// 信封与 TLS 两种监听共用同一条解码路径，因此入口流做类型擦除。
trait ControlStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ControlStream for T {}
type BoxedStream = Box<dyn ControlStream>;
type TcpStreamSink = SplitSink<Framed<BoxedStream, BytesCodec>, Bytes>;

/// 监听接到的连接。WebSocket 只在明文监听上提供。
enum IncomingStream {
    Plain(TcpStream),
    Tls(tokio_rustls::server::TlsStream<TcpStream>),
}
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
enum Sink {
    TcpStream(TcpStreamSink),
    Ws(WsSink),
}
type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
const CHECK_RELAY_TIMEOUT: u64 = 3_000;
/// TLS 握手超时。握手阶段不进入帧处理，需单独限制。
const TLS_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
/// 客户端单条消息上限，单位 KiB。0 或非法值回退默认值。
const DEFAULT_MAX_MESSAGE_KB: usize = 64;
/// 可调到无上限的开关不算上限。
const MAX_MESSAGE_KB_CAP: usize = 64 << 10;
/// tungstenite 0.17 的默认帧上限，调大 MAX_MESSAGE_KB 时不越过它。
const WS_DEFAULT_MAX_FRAME_SIZE: usize = 16 << 20;
static MAX_MESSAGE: Lazy<usize> = Lazy::new(|| max_message_kb(&get_arg("MAX_MESSAGE_KB")) << 10);

fn max_message_kb(arg: &str) -> usize {
    match arg.parse::<usize>() {
        Ok(kb) if kb > 0 => kb.min(MAX_MESSAGE_KB_CAP),
        _ => DEFAULT_MAX_MESSAGE_KB,
    }
}

/// OnlineResponse 的位图按字节从左到右排列，空列表返回空位图。
fn encode_online_states(online: &[bool]) -> Bytes {
    let mut states = BytesMut::zeroed((online.len() + 7) / 8);
    for (index, is_online) in online.iter().enumerate() {
        if *is_online {
            states[index / 8] |= 0x01 << (7 - index % 8);
        }
    }
    states.freeze()
}

/// 信封路径只在注册真正成功时安装推送会话。
fn sealed_session_allowed(msg: &RendezvousMessage) -> bool {
    match msg.union.as_ref() {
        Some(rendezvous_message::Union::RegisterPkResponse(response)) => {
            response.result.value() == 0
        }
        Some(rendezvous_message::Union::RegisterPeerResponse(_)) => true,
        _ => false,
    }
}
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);
const MAX_RELAY_UUID_LEN: usize = 128;

// The peer sends this uuid to whatever relay_server names, so keep control bytes out of it.
fn validate_relay_uuid(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > MAX_RELAY_UUID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid relay UUID");
    }
    Ok(())
}

// A peer acknowledging a RequestRelay leaves both fields empty.
fn validate_relay_response(uuid: &str, relay_server: &str) -> Result<(), &'static str> {
    if uuid.is_empty() && relay_server.is_empty() {
        return Ok(());
    }
    validate_relay_uuid(uuid)
}

// Store punch hole requests
use once_cell::sync::Lazy;
use tokio::sync::Mutex as TokioMutex; // differentiate if needed
#[derive(Clone)]
struct PunchReqEntry {
    tm: Instant,
    from_ip: String,
    to_ip: String,
    to_id: String,
}
static PUNCH_REQS: Lazy<TokioMutex<VecDeque<PunchReqEntry>>> =
    Lazy::new(|| TokioMutex::new(VecDeque::new()));
const PUNCH_REQ_DEDUPE_SEC: u64 = 60;
static PUNCH_REQ_MAX: Lazy<usize> =
    Lazy::new(|| get_arg("MAX_PUNCH_REQUESTS").parse().unwrap_or(100_000));

async fn record_punch_req(from_ip: String, to_ip: String, to_id: String) {
    let max = *PUNCH_REQ_MAX;
    if max == 0 {
        return;
    }
    let mut lock = PUNCH_REQS.lock().await;
    let mut dup = false;
    for e in lock.iter().rev().take(30) {
        // only check recent tail subset for speed
        if e.from_ip == from_ip && e.to_id == to_id {
            if e.tm.elapsed().as_secs() < PUNCH_REQ_DEDUPE_SEC {
                dup = true;
            }
            break;
        }
    }
    if !dup {
        if lock.len() >= max {
            lock.pop_front();
        }
        lock.push_back(PunchReqEntry {
            tm: Instant::now(),
            from_ip,
            to_ip,
            to_id,
        });
    }
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Option<Ipv4Network>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
}

#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, Sink>>>,
    pm: PeerMap,
    federation: Federation,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
    sessions: Arc<Mutex<Sessions>>,
    sealed_out: mpsc::UnboundedSender<SealedOutput>,
}

enum LoopFailure {
    UdpSocket,
    TlsListener,
    Listener3,
    Listener2,
    Listener,
    ConsoleListener,
}

impl RendezvousServer {
    pub fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        Self::start_with_bind(None, port, serial, key, rmem)
    }

    #[tokio::main(flavor = "multi_thread")]
    pub async fn start_with_bind(
        bind_addr: Option<IpAddr>,
        port: i32,
        serial: i32,
        key: &str,
        rmem: usize,
    ) -> ResultType<()> {
        let (key, sk) = Self::get_server_sk(key)?;
        let nat_port = port - 1;
        let ws_port = port + 2;
        let node_id = get_arg("FEDERATION_NODE_ID");
        let federation_master = get_arg("FEDERATION_MASTER");
        let federation_bind = get_arg("FEDERATION_BIND");
        let federation_key = get_arg("FEDERATION_KEY");
        let federation_relay = get_arg_or(
            "FEDERATION_RELAY",
            get_arg("relay-servers")
                .split(',')
                .find(|value| !value.is_empty())
                .unwrap_or_default()
                .to_owned(),
        );
        let (federation, mut federation_rx) =
            if node_id.is_empty() && federation_master.is_empty() && federation_bind.is_empty() {
                Federation::disabled()
            } else {
                Federation::start(
                    node_id.clone(),
                    federation_master,
                    federation_bind,
                    federation_key,
                    federation_relay,
                )
                .await?
            };
        let pm = PeerMap::new(federation.node_id().to_owned()).await?;
        log::info!("serial={}", serial);
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        let mut socket = create_udp_listener(bind_addr, port, rmem).await?;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let (mut sealed_rx, sealed_out) = match seal::SealConfig::from_env()? {
            Some(config) => {
                log::info!("sealed control plane on udp/{}", config.port);
                seal::start(bind_addr, config).await?
            }
            None => {
                let (_tx, rx) = mpsc::channel::<SealedRequest>(1);
                let (out_tx, _out_rx) = mpsc::unbounded_channel::<SealedOutput>();
                (rx, out_tx)
            }
        };
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask = get_arg("mask").parse().ok();
        let local_ip = if mask.is_none() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm,
            federation,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                local_ip,
            }),
            sessions: Arc::new(Mutex::new(Sessions::new())),
            sealed_out,
        };
        log::info!("mask: {:?}", rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        rs.parse_relay_servers(&get_arg("relay-servers"));
        crate::federation_directory::start(rs.pm.clone(), rs.federation.clone()).await?;
        let mut listener = create_tcp_listener(bind_addr, port).await?;
        let mut listener2 = create_tcp_listener(bind_addr, nat_port).await?;
        let mut listener3 = create_tcp_listener(bind_addr, ws_port).await?;
        let mut listener_console = listen_console(bind_addr, nat_port as _).await?;
        let tls = crate::control_tls::from_env(
            "RENDEZVOUS_TLS_PORT",
            "RENDEZVOUS_TLS_CERT",
            "RENDEZVOUS_TLS_KEY",
            crate::control_tls::DEFAULT_TLS_PORT,
        )?;
        let tls_port = tls.as_ref().map(|tls| tls.port).unwrap_or(0);
        let tls_acceptor = tls.as_ref().map(|tls| tls.acceptor.clone());
        let mut listener_tls = match tls_port {
            0 => None,
            port => Some(create_tcp_listener(bind_addr, port as _).await?),
        };
        if let Some(listener) = listener_tls.as_ref() {
            log::info!(
                "Listening on tcp {} for TLS control",
                listener.local_addr()?
            );
        }
        log::info!("Listening on tcp/udp {}", listener.local_addr()?);
        log::info!(
            "Listening on tcp {}, extra port for NAT test",
            listener2.local_addr()?
        );
        log::info!("Listening on websocket {}", listener3.local_addr()?);
        log::info!("MAX_MESSAGE_KB={}", *MAX_MESSAGE >> 10);
        let test_addr = get_arg("TEST_HBBS");
        if get_arg("ALWAYS_USE_RELAY").to_uppercase() == "Y" {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            tokio::spawn(async move {
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run hbbs test with {test_addr}: {err}");
                            std::process::exit(1);
                        }
                    } else {
                        log::error!("Failed to run hbbs test with {test_addr}: {err}");
                        std::process::exit(1);
                    }
                }
            });
        };
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut listener_console,
                        &mut socket,
                        &key,
                        tls_acceptor.clone(),
                        &mut listener_tls,
                        &mut sealed_rx,
                        &mut federation_rx,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(bind_addr, port, rmem).await?;
                    }
                    LoopFailure::TlsListener => {
                        drop(listener_tls);
                        listener_tls = match tls_port {
                            0 => None,
                            port => Some(create_tcp_listener(bind_addr, port as _).await?),
                        };
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(bind_addr, port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(bind_addr, nat_port).await?;
                    }
                    LoopFailure::ConsoleListener => {
                        drop(listener_console.take());
                        listener_console = listen_console(bind_addr, nat_port as _).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(bind_addr, ws_port).await?;
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
        )
    }

    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        listener_console: &mut Option<TcpListener>,
        socket: &mut FramedSocket,
        key: &str,
        tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
        listener_tls: &mut Option<TcpListener>,
        sealed_rx: &mut mpsc::Receiver<SealedRequest>,
        federation_rx: &mut mpsc::UnboundedReceiver<FederationEvent>,
    ) -> LoopFailure {
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        loop {
            tokio::select! {
                _ = timer_check_relay.tick() => {
                    if self.relay_servers0.len() > 1 {
                        let rs = self.relay_servers0.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                        });
                    }
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => {
                            if !is_deliverable_addr(addr) {
                                log::debug!("drop udp message to invalid destination {}", addr);
                            } else if let Err(err) = Reply::udp(
                                &mut *socket,
                                self.sessions.clone(),
                                self.sealed_out.clone(),
                            )
                            .send(msg.as_ref(), addr)
                            .await
                            {
                                // tokio-util retries a failed frame on every later send,
                                // so the socket must be rebuilt to clear it.
                                log::warn!("udp send to {} failed: {}", addr, err);
                                return LoopFailure::UdpSocket;
                            }
                        }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                        Data::RelayServers(rs) => { self.relay_servers = Arc::new(rs); }
                    }
                }
                Some(request) = sealed_rx.recv() => {
                    if let Err(err) = self.handle_sealed(request).await {
                        log::warn!("sealed request failed: {}", err);
                    }
                }
                Some(event) = federation_rx.recv() => {
                    let mut reply = Reply::udp(
                        &mut *socket,
                        self.sessions.clone(),
                        self.sealed_out.clone(),
                    );
                    if let Err(err) = self.handle_federation_event(event, &mut reply).await {
                        log::warn!("federation event failed: {}", err);
                    }
                }
                res = socket.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            let addr: SocketAddr = addr.into();
                            let mut reply = Reply::udp(
                                &mut *socket,
                                self.sessions.clone(),
                                self.sealed_out.clone(),
                            );
                            if let Err(err) = self.handle_udp(&bytes, addr, &mut reply).await {
                                // A failed send leaves its frame buffered inside
                                // tokio-util, so rebuild the socket to clear it.
                                log::warn!("udp message from {:?} not handled: {}", addr, err);
                                return LoopFailure::UdpSocket;
                            }
                        }
                        Some(Err(err)) => {
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = accept_or_pending(listener_console.as_ref()) => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("console listener.accept failed: {}", err);
                           return LoopFailure::ConsoleListener;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true).await;
                        }
                        Err(err) => {
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = accept_or_pending(listener_tls.as_ref()) => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            if let Some(acceptor) = tls_acceptor.clone() {
                                self.handle_listener_tls(stream, addr, key, acceptor).await;
                            }
                        }
                        Err(err) => {
                            log::error!("TLS listener.accept failed: {}", err);
                            return LoopFailure::TlsListener;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false).await;
                        }
                       Err(err) => {
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &[u8],
        addr: SocketAddr,
        reply: &mut Reply<'_>,
    ) -> ResultType<()> {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        if !reply.is_sealed() {
                            // 端点改走明文时丢弃旧信封会话，避免它继承加密推送。
                            self.sessions.lock().await.remove_addr(addr);
                        }
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        let id = rp.id;
                        reply.set_peer(&id);
                        self.update_addr(id.clone(), addr, reply).await?;
                        self.publish_peer(&id).await;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            // 信封路径不推送配置，避免在注册应答之外再产生未封装的报文。
                            if !reply.is_sealed() {
                                reply.send(&msg_out, addr).await?;
                            }
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    if !reply.is_sealed() {
                        // 端点改走明文时丢弃旧信封会话，避免它继承加密推送。
                        self.sessions.lock().await.remove_addr(addr);
                    }
                    if rk.uuid.is_empty() || rk.pk.is_empty() {
                        return Ok(());
                    }
                    let id = rk.id;
                    reply.set_peer(&id);
                    let ip = addr.ip().to_string();
                    if id.len() < 6 || id.len() > MAX_PEER_ID_LEN {
                        return send_rk_res(reply, addr, UUID_MISMATCH).await;
                    } else if !self.check_ip_blocker(&ip, &id).await {
                        return send_rk_res(reply, addr, TOO_FREQUENT).await;
                    }
                    // 判定只看本地注册与已登记的恢复公钥；叶子租约只提供 uuid/pk 视图，
                    // 不能拿它的来源地址参与比较。
                    let payload = if is_rustnet_id(&id) {
                        RotationPayload::parse(&rk.old_id)
                    } else {
                        None
                    };
                    let known = match self.pm.known_peer(&id).await {
                        Ok(known) => known,
                        Err(err) => {
                            log::error!("Peer {} registration lookup failed: {}", id, err);
                            return send_rk_res(
                                reply,
                                addr,
                                register_pk_response::Result::SERVER_ERROR,
                            )
                            .await;
                        }
                    };
                    let recovery = match self.pm.recovery(&id).await {
                        Ok(recovery) => recovery,
                        Err(err) => {
                            log::error!("Peer {} recovery lookup failed: {}", id, err);
                            return send_rk_res(
                                reply,
                                addr,
                                register_pk_response::Result::SERVER_ERROR,
                            )
                            .await;
                        }
                    };
                    let incoming = Incoming {
                        id: &id,
                        uuid: &rk.uuid,
                        pk: &rk.pk,
                        ip: &ip,
                    };
                    let verdict = decide(
                        known.as_ref(),
                        recovery.as_deref(),
                        &incoming,
                        payload.as_ref(),
                    );
                    if !verdict.accept {
                        log::warn!("Peer {} registration rejected: {}", id, verdict.reason);
                        return send_rk_res(reply, addr, UUID_MISMATCH).await;
                    }
                    let pk_changed = verdict.pk_changed;
                    let local_ip_changed =
                        known.as_ref().and_then(|known| known.local_ip.as_deref())
                            != Some(ip.as_str());
                    if let Some(recovery_pk) = verdict.enroll_recovery.as_deref() {
                        if let Err(err) = self.pm.remember_recovery(&id, recovery_pk).await {
                            log::error!("Peer {} recovery key store failed: {}", id, err);
                        }
                    }
                    let peer = self.pm.get_or(&id).await;
                    let mut req_pk = peer.read().await.reg_pk;
                    if req_pk.1.elapsed().as_secs() > 6 {
                        req_pk.0 = 0;
                    } else if req_pk.0 > 2 {
                        return send_rk_res(reply, addr, TOO_FREQUENT).await;
                    }
                    req_pk.0 += 1;
                    req_pk.1 = Instant::now();
                    peer.write().await.reg_pk = req_pk;
                    if local_ip_changed {
                        let mut lock = IP_CHANGES.lock().await;
                        if let Some((tm, ips)) = lock.get_mut(&id) {
                            if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                                *tm = Instant::now();
                                ips.clear();
                                ips.insert(ip.clone(), 1);
                            } else if let Some(v) = ips.get_mut(&ip) {
                                *v += 1;
                            } else {
                                ips.insert(ip.clone(), 1);
                            }
                        } else {
                            lock.insert(
                                id.clone(),
                                (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                            );
                        }
                    }
                    // 内存里只有远端租约或记录已失效时要接管：否则本地没有可用地址，
                    // 会一直向设备索要 request_pk，也永远不会发布自己的租约。
                    let takeover = self.pm.needs_local_takeover(&id).await;
                    if pk_changed || local_ip_changed || takeover {
                        self.pm
                            .update_pk(id.clone(), peer, addr, rk.uuid, rk.pk, ip)
                            .await;
                    }
                    self.publish_peer(&id).await;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_register_pk_response(RegisterPkResponse {
                        result: register_pk_response::Result::OK.into(),
                        ..Default::default()
                    });
                    reply.send(&msg_out, addr).await?
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    let source_addr = AddrMangle::decode(&phs.socket_addr);
                    let has_route = !phs.id.is_empty()
                        && self
                            .federation
                            .route_for(source_addr, Some(&phs.id))
                            .await
                            .is_some();
                    let is_local_peer =
                        !phs.id.is_empty() && self.pm.get_in_memory(&phs.id).await.is_some();
                    if has_route || is_local_peer {
                        allow_err!(self.handle_hole_sent(phs, addr, Some(reply)).await);
                    }
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    let source_addr = AddrMangle::decode(&la.socket_addr);
                    let has_route = !la.id.is_empty()
                        && self
                            .federation
                            .route_for(source_addr, Some(&la.id))
                            .await
                            .is_some();
                    let is_local_peer =
                        !la.id.is_empty() && self.pm.get_in_memory(&la.id).await.is_some();
                    if has_route || is_local_peer {
                        allow_err!(self.handle_local_addr(la, addr, Some(reply)).await);
                    }
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        reply.send(&msg_out, addr).await?;
                    }
                }
                // UDP 版 NAT 测试：返回本端观察到的源端口，供对端构造 UDP 候选。
                // 上游客户端只在 TCP 上做 NAT 测试，因此这里新增分支不影响兼容性。
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    reply.send(&msg_out, addr).await?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp(
        &mut self,
        bytes: &[u8],
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        key: &str,
        ws: bool,
        allow_online: bool,
    ) -> bool {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        self.tcp_punch.lock().await.insert(try_into_v4(addr), sink);
                    }
                    if self.pm.remote_owner(&ph.id).await.is_some() {
                        allow_err!(self.handle_remote_punch_request(addr, ph, key).await);
                    } else {
                        allow_err!(self.handle_tcp_punch_hole_request(addr, ph, key, ws).await);
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RequestRelay(mut rf)) => {
                    if let Err(err) = validate_relay_uuid(&rf.uuid) {
                        log::warn!(
                            "Drop RequestRelay from {addr}: {err} (length {})",
                            rf.uuid.len()
                        );
                        return false;
                    }
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        self.tcp_punch.lock().await.insert(try_into_v4(addr), sink);
                    }
                    if self.pm.remote_owner(&rf.id).await.is_some() {
                        rf.socket_addr = AddrMangle::encode(addr).into();
                        allow_err!(self.handle_remote_forward_request(addr, rf).await);
                        return true;
                    }
                    let peer_addr = match self.pm.get_in_memory(&rf.id).await {
                        Some(peer) => {
                            let peer = peer.read().await;
                            peer.is_reachable().then_some(peer.socket_addr)
                        }
                        None => None,
                    };
                    match peer_addr {
                        Some(peer_addr) => {
                            let mut msg_out = RendezvousMessage::new();
                            rf.socket_addr = AddrMangle::encode(addr).into();
                            msg_out.set_request_relay(rf);
                            self.tx.send(Data::Msg(msg_out.into(), peer_addr)).ok();
                        }
                        None => {
                            log::debug!(
                                "relay request for unreachable peer {} from {}",
                                rf.id,
                                addr
                            );
                            allow_err!(
                                self.send_to_tcp_sync(relay_refusal("peer offline"), addr)
                                    .await
                            );
                        }
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    if let Err(err) = validate_relay_response(&rr.uuid, &rr.relay_server) {
                        log::warn!(
                            "Drop RelayResponse from {addr}: {err} (length {})",
                            rr.uuid.len()
                        );
                        return false;
                    }
                    let addr_b = relay_response_source_addr(&rr);
                    if let Ok(true) = self.forward_relay_response(addr_b, rr.clone()).await {
                        return true;
                    }
                    rr.socket_addr = Default::default();
                    let id = rr.id();
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(addr.ip(), addr_b.ip());
                        }
                    }
                    msg_out.set_relay_response(rr);
                    allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    allow_err!(self.handle_hole_sent(phs, addr, None).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(sink, msg_out).await;
                }
                Some(rendezvous_message::Union::OnlineRequest(or)) if allow_online => {
                    let response = self.online_response(&or.peers).await;
                    Self::send_to_sink(sink, response).await;
                    return true;
                }
                Some(rendezvous_message::Union::RegisterPk(_)) => {
                    let res = register_pk_response::Result::NOT_SUPPORT;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_register_pk_response(RegisterPkResponse {
                        result: res.into(),
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, msg_out).await;
                }
                _ => {}
            }
        }
        false
    }

    /// 信封路径：握手与解密由 `seal` 模块完成，这里只做分发与应答封装。
    async fn handle_sealed(&mut self, request: SealedRequest) -> ResultType<()> {
        let SealedRequest {
            addr,
            ephemeral,
            frame,
            stage,
        } = request;
        let Ok(parsed) = RendezvousMessage::parse_from_bytes(&frame.body) else {
            return Ok(());
        };
        let (peer_id, is_register_pk) = match parsed.union.as_ref() {
            // 信封路径只服务 RustNet 节点；原版客户端没有信封实现。
            Some(rendezvous_message::Union::RegisterPeer(rp)) if is_rustnet_id(&rp.id) => {
                (Some(rp.id.clone()), false)
            }
            Some(rendezvous_message::Union::RegisterPk(rk)) if is_rustnet_id(&rk.id) => {
                (Some(rk.id.clone()), true)
            }
            Some(rendezvous_message::Union::TestNatRequest(_)) => (None, false),
            // 信封路径只承载注册与 NAT 测试，其余消息静默丢弃。
            _ => return Ok(()),
        };
        let now = std::time::Instant::now();
        {
            let mut sessions = self.sessions.lock().await;
            sessions.expire(now);
            if frame.ack != [0u8; 8] {
                sessions.confirm(addr, &frame.ack);
            }
            if let Some(id) = peer_id.as_deref() {
                if !sessions.accept_request(id, ephemeral, frame.ts_ms, is_register_pk, now) {
                    log::debug!(
                        "sealed request from {} rejected: replay or stale timestamp",
                        addr
                    );
                    return Ok(());
                }
            }
        }
        let mut reply = Reply::sealed(self.sessions.clone(), self.sealed_out.clone());
        self.handle_udp(&frame.body, addr, &mut reply).await?;
        let mut out = reply.take_buffered();
        let Some(first) = out.first() else {
            return Ok(());
        };
        let installable = sealed_session_allowed(first);
        let first_body = first.write_to_bytes()?;
        let (datagram, keys) = seal::seal_reply(stage, &frame, &first_body)?;
        let _ = self.sealed_out.send(SealedOutput { addr, datagram });
        if installable {
            if let Some(id) = peer_id {
                self.sessions
                    .lock()
                    .await
                    .install(id, addr, frame.req_seq, frame.ts_ms, keys, now);
            }
        }
        out.remove(0);
        for msg in out {
            let body = msg.write_to_bytes()?;
            let mut rng = rn_seal::OsRng;
            let inner = rn_seal::Frame::new(0, now_ms(), body)
                .encode(&mut rng, rn_seal::plaintext_cap(false))?;
            match self.sessions.lock().await.seal(addr, &inner)? {
                Seal::Datagram(datagram) => {
                    let _ = self.sealed_out.send(SealedOutput { addr, datagram });
                }
                // 新会话要等对端在下一次请求里确认，才能用于推送。
                Seal::Pending => log::debug!("sealed push to {} dropped: session pending", addr),
                Seal::Plaintext => {}
            }
        }
        Ok(())
    }

    #[inline]
    async fn update_addr(
        &mut self,
        id: String,
        socket_addr: SocketAddr,
        reply: &mut Reply<'_>,
    ) -> ResultType<()> {
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
            if !request_pk {
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!("IP change of {} from {} to {}", id, old, socket_addr);
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_peer_response(RegisterPeerResponse {
            request_pk,
            ..Default::default()
        });
        reply.send(&msg_out, socket_addr).await
    }

    #[inline]
    async fn handle_hole_sent(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        reply: Option<&mut Reply<'_>>,
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!(
            "{} punch hole response to {:?} from {:?}",
            if reply.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let is_udp = reply.is_some();
        let route = self.federation.route_for(addr_a, Some(&phs.id)).await;
        if let Some(route) = route {
            let mut msg_out = RendezvousMessage::new();
            let pk = self.get_pk(&phs.version, phs.id.clone()).await;
            let p = build_punch_hole_response(
                phs,
                AddrMangle::encode(addr).into(),
                pk,
                route.source_relay.clone(),
                is_udp,
            );
            msg_out.set_punch_hole_response(p);
            self.forward_response(
                ForwardMessage {
                    kind: ForwardKind::ToSource,
                    source_node: self.federation.node_id().to_owned(),
                    target_node: route.source_node,
                    source_addr: route.source_addr.to_string(),
                    target_id: route.target_id,
                    source_relay: route.source_relay,
                    payload: Vec::new(),
                },
                msg_out,
            )
            .await?;
            return Ok(());
        }
        let mut msg_out = RendezvousMessage::new();
        let pk = self.get_pk(&phs.version, phs.id.clone()).await;
        let relay_server = phs.relay_server.clone();
        let p = build_punch_hole_response(
            phs,
            AddrMangle::encode(addr).into(),
            pk,
            relay_server,
            is_udp,
        );
        msg_out.set_punch_hole_response(p);
        // PunchHoleRequest 仅经 TCP/WS 进入并登记在 tcp_punch；UDP PunchHoleSent 只是为了
        // 观测被控端 UDP 出口地址，回复必须走控制端的 TCP/WS 连接，同时自然去重 UDP 重传。
        self.send_to_tcp(msg_out, addr_a).await;
        Ok(())
    }

    #[inline]
    async fn handle_local_addr(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        reply: Option<&mut Reply<'_>>,
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if reply.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let route = self.federation.route_for(addr_a, Some(&la.id)).await;
        if let Some(route) = route {
            let mut msg_out = RendezvousMessage::new();
            let mut p = PunchHoleResponse {
                socket_addr: la.local_addr.clone(),
                pk: self.get_pk(&la.version, la.id.clone()).await,
                relay_server: route.source_relay.clone(),
                socket_addr_v6: la.socket_addr_v6.clone(),
                ..Default::default()
            };
            p.set_is_local(true);
            copy_udp_candidates(&la.special_fields, &mut p.special_fields);
            msg_out.set_punch_hole_response(p);
            self.forward_response(
                ForwardMessage {
                    kind: ForwardKind::ToSource,
                    source_node: self.federation.node_id().to_owned(),
                    target_node: route.source_node,
                    source_addr: route.source_addr.to_string(),
                    target_id: route.target_id,
                    source_relay: route.source_relay,
                    payload: Vec::new(),
                },
                msg_out,
            )
            .await?;
            return Ok(());
        }
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.clone(),
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: la.relay_server,
            socket_addr_v6: la.socket_addr_v6,
            ..Default::default()
        };
        p.set_is_local(true);
        copy_udp_candidates(&la.special_fields, &mut p.special_fields);
        msg_out.set_punch_hole_response(p);
        self.send_to_tcp(msg_out, addr_a).await;
        Ok(())
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<(RendezvousMessage, Option<SocketAddr>)> {
        if !key.is_empty() && ph.licence_key != key {
            log::warn!(
                "Authentication failed from {} for peer {} - invalid key",
                addr,
                ph.id
            );
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        let id = ph.id.clone();
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            let (reachable, peer_addr) = {
                let r = peer.read().await;
                (r.is_reachable(), r.socket_addr)
            };
            if !reachable {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }

            // record punch hole request (from addr -> peer id/peer_addr)
            record_punch_req(
                try_into_v4(addr).ip().to_string(),
                try_into_v4(peer_addr).ip().to_string(),
                id.clone(),
            )
            .await;

            let mut msg_out = RendezvousMessage::new();
            let peer_is_lan = self.is_lan(peer_addr);
            let is_lan = self.is_lan(addr);
            let always_use_relay = ALWAYS_USE_RELAY.load(Ordering::SeqCst);
            let mut relay_server = self.get_relay_server(addr.ip(), peer_addr.ip());
            if always_use_relay || (peer_is_lan ^ is_lan) {
                if peer_is_lan {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
            }
            let force_symmetric = should_force_symmetric(always_use_relay, peer_is_lan, is_lan, &ph);
            let same_intranet: bool = !ws
                && (peer_is_lan && is_lan || {
                    match (peer_addr, addr) {
                        (SocketAddr::V4(a), SocketAddr::V4(b)) => a.ip() == b.ip(),
                        (SocketAddr::V6(a), SocketAddr::V6(b)) => a.ip() == b.ip(),
                        _ => false,
                    }
                });
            let socket_addr = AddrMangle::encode(addr).into();
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(build_fetch_local_addr(&ph, socket_addr, relay_server));
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_punch_hole(build_punch_hole(
                    ph,
                    socket_addr,
                    relay_server,
                    force_symmetric,
                ));
            }
            Ok((msg_out, Some(peer_addr)))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    #[inline]
    async fn online_response(&self, peers: &[String]) -> RendezvousMessage {
        let mut online = Vec::with_capacity(peers.len());
        for peer_id in peers {
            let is_online = match self.pm.get_in_memory(peer_id).await {
                Some(peer) => {
                    (peer.read().await.last_reg_time.elapsed().as_millis() as i64)
                        < PEER_REG_TIMEOUT_MS
                }
                None => false,
            };
            online.push(is_online);
        }

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: encode_online_states(&online),
            ..Default::default()
        });
        msg_out
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
    ) -> ResultType<()> {
        let msg_out = self.online_response(&peers).await;
        stream.send(&msg_out).await?;

        Ok(())
    }

    #[inline]
    async fn send_to_tcp(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        let mut tcp = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        tokio::spawn(async move {
            Self::send_to_sink(&mut tcp, msg).await;
        });
    }

    #[inline]
    async fn send_to_sink(sink: &mut Option<Sink>, msg: RendezvousMessage) {
        if let Some(sink) = sink.as_mut() {
            if let Ok(bytes) = msg.write_to_bytes() {
                match sink {
                    Sink::TcpStream(s) => {
                        allow_err!(s.send(Bytes::from(bytes)).await);
                    }
                    Sink::Ws(ws) => {
                        allow_err!(ws.send(tungstenite::Message::Binary(bytes)).await);
                    }
                }
            }
        }
    }

    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let mut sink = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        Self::send_to_sink(&mut sink, msg).await;
        Ok(())
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        if let Some(addr) = to_addr {
            self.tx.send(Data::Msg(msg.into(), addr))?;
        } else {
            self.send_to_tcp_sync(msg, addr).await?;
        }
        Ok(())
    }

    #[inline]
    async fn handle_udp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, false).await?;
        self.tx.send(Data::Msg(
            msg.into(),
            match to_addr {
                Some(addr) => addr,
                None => addr,
            },
        ))?;
        Ok(())
    }

    async fn publish_peer(&self, id: &str) {
        if let Some(lease) = self.pm.snapshot(id).await {
            self.federation.publish_peer(lease).await;
        }
    }

    async fn handle_federation_event(
        &mut self,
        event: FederationEvent,
        reply: &mut Reply<'_>,
    ) -> ResultType<()> {
        match event {
            FederationEvent::Connected {
                node_id,
                relay_server,
            } => {
                log::info!(
                    "federation connected: node={} relay={}",
                    node_id,
                    relay_server
                );
                let snapshots = self.pm.snapshots().await;
                if self.federation.is_master() {
                    for lease in snapshots {
                        self.federation.send_peer_to(&node_id, lease).await;
                    }
                } else {
                    for lease in snapshots {
                        self.federation.publish_peer(lease).await;
                    }
                }
            }
            FederationEvent::Disconnected { node_id } => {
                let ids = self.pm.remove_remote(&node_id).await;
                for id in ids {
                    self.federation.publish_remove(node_id.clone(), id).await;
                }
            }
            FederationEvent::Peer { from_node, lease } => {
                self.pm
                    .upsert_remote(from_node.clone(), lease.clone())
                    .await;
                if self.federation.is_master() {
                    self.federation
                        .broadcast_peer(lease, Some(&from_node))
                        .await;
                }
            }
            FederationEvent::PeerRemove {
                from_node,
                owner,
                id,
            } => {
                if self.federation.is_master() && owner != from_node {
                    log::warn!(
                        "rejecting federation peer removal: link={} owner={}",
                        from_node,
                        owner
                    );
                    return Ok(());
                }
                self.pm.remove_remote_peer(&owner, &id).await;
                if self.federation.is_master() {
                    self.federation
                        .broadcast_remove(owner, id, Some(&from_node))
                        .await;
                }
            }
            FederationEvent::Forward { from_node, message } => {
                if self.federation.is_master() && message.source_node != from_node {
                    log::warn!(
                        "rejecting federation forward: link={} source={}",
                        from_node,
                        message.source_node
                    );
                    return Ok(());
                }
                if message.target_node != self.federation.node_id() {
                    if self.federation.is_master() {
                        let target_node = message.target_node.clone();
                        self.federation.send_forward_to(&target_node, message).await;
                    }
                    return Ok(());
                }
                match message.kind {
                    ForwardKind::ToPeer => {
                        self.handle_federated_to_peer(message, reply).await?;
                    }
                    ForwardKind::ToSource => {
                        self.handle_federated_to_source(message, reply).await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_federated_to_peer(
        &mut self,
        message: ForwardMessage,
        reply: &mut Reply<'_>,
    ) -> ResultType<()> {
        let source_addr = message.source_addr.parse::<SocketAddr>()?;
        let mut msg = RendezvousMessage::parse_from_bytes(&message.payload)?;
        let peer = self.pm.get_in_memory(&message.target_id).await;
        let Some(peer) = peer else {
            return self
                .forward_failure(message, &msg, punch_hole_response::Failure::ID_NOT_EXIST)
                .await;
        };
        let (peer_addr, owner, reachable) = {
            let peer = peer.read().await;
            (peer.socket_addr, peer.owner.clone(), peer.is_reachable())
        };
        if owner != self.federation.node_id() || !reachable {
            return self
                .forward_failure(message, &msg, punch_hole_response::Failure::OFFLINE)
                .await;
        }
        let local_relay = self.local_relay_server();
        if !rewrite_federated_request_relay(&mut msg, &local_relay) {
            let mut response = RendezvousMessage::new();
            let mut relay_response = RelayResponse::new();
            relay_response.refuse_reason = "local relay not configured".to_owned();
            response.set_relay_response(relay_response);
            return self.forward_response(message, response).await;
        }
        self.federation
            .remember_route(RemoteRoute {
                source_node: message.source_node.clone(),
                source_addr,
                target_id: message.target_id.clone(),
                source_relay: message.source_relay.clone(),
                expires_at: Instant::now() + std::time::Duration::from_secs(60),
            })
            .await;
        self.send_to_client(msg, peer_addr, reply).await
    }

    async fn handle_federated_to_source(
        &mut self,
        message: ForwardMessage,
        reply: &mut Reply<'_>,
    ) -> ResultType<()> {
        let source_addr = message.source_addr.parse::<SocketAddr>()?;
        let msg = RendezvousMessage::parse_from_bytes(&message.payload)?;
        self.send_to_client(msg, source_addr, reply).await
    }

    async fn forward_failure(
        &self,
        message: ForwardMessage,
        request: &RendezvousMessage,
        failure: punch_hole_response::Failure,
    ) -> ResultType<()> {
        let mut msg = RendezvousMessage::new();
        if matches!(
            request.union,
            Some(rendezvous_message::Union::RequestRelay(_))
        ) {
            let mut response = RelayResponse::new();
            response.refuse_reason = match failure {
                punch_hole_response::Failure::OFFLINE => "peer offline",
                _ => "peer id does not exist",
            }
            .to_owned();
            msg.set_relay_response(response);
        } else {
            msg.set_punch_hole_response(PunchHoleResponse {
                failure: failure.into(),
                ..Default::default()
            });
        }
        self.forward_response(message, msg).await
    }

    async fn forward_response(
        &self,
        route: ForwardMessage,
        mut msg: RendezvousMessage,
    ) -> ResultType<()> {
        if let Some(rendezvous_message::Union::RelayResponse(rr)) = msg.union.as_mut() {
            rr.relay_server = route.source_relay.clone();
        }
        if let Some(rendezvous_message::Union::PunchHoleResponse(response)) = msg.union.as_mut() {
            response.relay_server = route.source_relay.clone();
        }
        let target_node = forward_message_target_node(&route).to_owned();
        self.federation
            .send_forward(ForwardMessage {
                kind: ForwardKind::ToSource,
                source_node: self.federation.node_id().to_owned(),
                target_node,
                source_addr: route.source_addr,
                target_id: route.target_id,
                source_relay: route.source_relay,
                payload: msg.write_to_bytes()?,
            })
            .await;
        Ok(())
    }

    async fn send_to_client(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
        reply: &mut Reply<'_>,
    ) -> ResultType<()> {
        if !is_deliverable_addr(addr) {
            bail!("cannot send to invalid address {}", addr);
        }
        let mut sink = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        if sink.is_some() {
            Self::send_to_sink(&mut sink, msg).await;
        } else {
            reply.send(&msg, addr).await?;
        }
        Ok(())
    }

    async fn handle_remote_punch_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
    ) -> ResultType<()> {
        if !key.is_empty() && ph.licence_key != key {
            let mut msg = RendezvousMessage::new();
            msg.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            let mut socket = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
            Self::send_to_sink(&mut socket, msg).await;
            return Ok(());
        }
        let target_id = ph.id.clone();
        let Some(target_node) = self.pm.remote_owner(&target_id).await else {
            return Ok(());
        };
        if let Some(peer) = self.pm.get(&target_id).await {
            if peer.read().await.last_reg_time.elapsed().as_millis() as i64 >= PEER_REG_TIMEOUT_MS {
                let mut msg = RendezvousMessage::new();
                msg.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                let mut socket = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
                Self::send_to_sink(&mut socket, msg).await;
                return Ok(());
            }
        }
        let mut msg = RendezvousMessage::new();
        let relay_server = self
            .federation
            .relay_for(&target_node)
            .await
            .unwrap_or_default();
        msg.set_punch_hole(build_punch_hole(
            ph,
            AddrMangle::encode(addr).into(),
            relay_server,
            false,
        ));
        self.federation
            .send_forward(ForwardMessage {
                kind: ForwardKind::ToPeer,
                source_node: self.federation.node_id().to_owned(),
                target_node,
                source_addr: addr.to_string(),
                target_id,
                source_relay: self.local_relay_server(),
                payload: msg.write_to_bytes()?,
            })
            .await;
        Ok(())
    }

    async fn handle_remote_forward_request(
        &mut self,
        addr: SocketAddr,
        mut rf: RequestRelay,
    ) -> ResultType<()> {
        let target_id = rf.id.clone();
        let Some(target_node) = self.pm.remote_owner(&target_id).await else {
            return Ok(());
        };
        rf.socket_addr = AddrMangle::encode(addr).into();
        let mut msg = RendezvousMessage::new();
        msg.set_request_relay(rf);
        self.federation
            .send_forward(ForwardMessage {
                kind: ForwardKind::ToPeer,
                source_node: self.federation.node_id().to_owned(),
                target_node,
                source_addr: addr.to_string(),
                target_id,
                source_relay: self.local_relay_server(),
                payload: msg.write_to_bytes()?,
            })
            .await;
        Ok(())
    }

    async fn forward_relay_response(
        &mut self,
        source_addr: SocketAddr,
        mut rr: RelayResponse,
    ) -> ResultType<bool> {
        let route = self.federation.route_for(source_addr, Some(rr.id())).await;
        let Some(route) = route else {
            return Ok(false);
        };
        rr.socket_addr = Default::default();
        let id = rr.id().to_owned();
        if !id.is_empty() {
            let pk = self.get_pk(&rr.version, id).await;
            rr.set_pk(pk);
        }
        rr.relay_server = route.source_relay.clone();
        let mut msg = RendezvousMessage::new();
        msg.set_relay_response(rr);
        self.forward_response(
            ForwardMessage {
                kind: ForwardKind::ToSource,
                source_node: self.federation.node_id().to_owned(),
                target_node: route.source_node,
                source_addr: route.source_addr.to_string(),
                target_id: route.target_id,
                source_relay: route.source_relay,
                payload: Vec::new(),
            },
            msg,
        )
        .await?;
        Ok(true)
    }

    fn local_relay_server(&self) -> String {
        self.relay_servers.first().cloned().unwrap_or_default()
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        let now = Instant::now();
        if let Some(old) = lock.get_mut(ip) {
            let counter = &mut old.0;
            if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
                counter.0 = 0;
            } else if counter.0 > 30 {
                return false;
            }
            counter.0 += 1;
            counter.1 = now;

            let counter = &mut old.1;
            let is_new = counter.0.get(id).is_none();
            if counter.1.elapsed().as_secs() > DAY_SECONDS {
                counter.0.clear();
            } else if counter.0.len() > 300 {
                return !is_new;
            }
            if is_new {
                counter.0.insert(id.to_owned());
            }
            counter.1 = now;
        } else {
            lock.insert(ip.to_owned(), ((0, now), (Default::default(), now)));
        }
        true
    }

    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let rs = get_servers(relay_servers, "relay-servers");
        self.relay_servers0 = Arc::new(rs);
        self.relay_servers = self.relay_servers0.clone();
    }

    fn get_relay_server(&self, _pa: IpAddr, _pb: IpAddr) -> String {
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % self.relay_servers.len();
        self.relay_servers[i].clone()
    }

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "punch-requests(pr) [<number>] [-]",
                    "always-use-relay(aur)",
                    "test-geo(tg) <ip1> <ip2>"
                )
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("punch-requests" | "pr") => {
                use std::fmt::Write as _;
                let mut lock = PUNCH_REQS.lock().await;
                let arg = fds.next();
                if let Some("-") = arg {
                    lock.clear();
                } else {
                    let mut start = arg.and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut page_size = fds
                        .next()
                        .and_then(|x| x.parse::<usize>().ok())
                        .unwrap_or(10);
                    if page_size == 0 {
                        page_size = 10;
                    }
                    for (_, e) in lock.iter().enumerate().skip(start).take(page_size) {
                        let age = e.tm.elapsed();
                        let event_system = std::time::SystemTime::now() - age;
                        let event_iso = chrono::DateTime::<chrono::Utc>::from(event_system)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = writeln!(
                            res,
                            "{} {} -> {}@{}",
                            event_iso, e.from_ip, e.to_id, e.to_ip
                        );
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b));
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a));
                        }
                    }
                }
            }
            _ => {}
        }
        res
    }

    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let mut rs = self.clone();
        let ip = try_into_v4(addr).ip();
        if ip.is_loopback() {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        if let Err(err) = timeout(1000, stream.write_all(res.as_bytes()))
                            .await
                            .unwrap_or_else(|elapsed| Err(elapsed.into()))
                        {
                            log::warn!("Failed to send the console reply: {err}");
                        }
                    }
                }
            });
            return;
        }
        let mut stream = FramedStream::from(stream, addr);
        stream.0.codec_mut().set_max_packet_length(*MAX_MESSAGE);
        tokio::spawn(async move {
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, or.peers).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        self.spawn_listener(IncomingStream::Plain(stream), addr, key, ws);
    }

    async fn handle_listener_tls(
        &self,
        stream: TcpStream,
        addr: SocketAddr,
        key: &str,
        acceptor: tokio_rustls::TlsAcceptor,
    ) {
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            let handshake = timeout(TLS_HANDSHAKE_TIMEOUT_MS, acceptor.accept(stream)).await;
            match handshake {
                Ok(Ok(stream)) => {
                    allow_err!(
                        rs.handle_listener_inner(IncomingStream::Tls(stream), addr, &key, false)
                            .await
                    );
                }
                Ok(Err(err)) => log::debug!("TLS handshake with {:?} failed: {}", addr, err),
                Err(_) => log::debug!(
                    "TLS handshake with {:?} timed out after {}ms",
                    addr,
                    TLS_HANDSHAKE_TIMEOUT_MS
                ),
            }
        });
    }

    fn spawn_listener(&self, stream: IncomingStream, addr: SocketAddr, key: &str, ws: bool) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: IncomingStream,
        mut addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let mut sink;
        if ws {
            let IncomingStream::Plain(stream) = stream else {
                bail!("websocket listener requires a plain stream");
            };
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            let callback = |req: &Request, response: Response| {
                let headers = req.headers();
                // X-Real-IP / X-Forwarded-For are trusted as-is so that the real
                // client IP is preserved when the WebSocket port runs behind a
                // reverse proxy (WSS). They are NOT validated: anyone who can reach
                // this port directly can spoof an arbitrary IP, bypassing IP-based
                // rate limiting / blocking and corrupting logged IPs. Do not expose
                // the WebSocket port directly to untrusted networks; only the
                // reverse proxy, which overwrites these headers, should be able to
                // connect to it.
                // https://github.com/rustdesk/rustdesk-server/issues/634
                let real_ip = headers
                    .get("X-Real-IP")
                    .or_else(|| headers.get("X-Forwarded-For"))
                    .and_then(|header_value| header_value.to_str().ok());
                if let Some(ip) = real_ip {
                    if ip.contains('.') {
                        addr = format!("{ip}:0").parse().unwrap_or(addr);
                    } else {
                        addr = format!("[{ip}]:0").parse().unwrap_or(addr);
                    }
                }
                Ok(response)
            };
            let ws_config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
                max_message_size: Some(*MAX_MESSAGE),
                max_frame_size: Some((*MAX_MESSAGE).min(WS_DEFAULT_MAX_FRAME_SIZE)),
                ..Default::default()
            };
            let ws_stream = timeout(
                30_000,
                tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
            )
            .await??;
            let (a, mut b) = ws_stream.split();
            sink = Some(Sink::Ws(a));
            while let Ok(Some(Ok(msg))) = timeout(30_000, b.next()).await {
                if let tungstenite::Message::Binary(bytes) = msg {
                    if !self
                        .handle_tcp(&bytes, &mut sink, addr, key, ws, false)
                        .await
                    {
                        break;
                    }
                }
            }
        } else {
            let allow_online = matches!(&stream, IncomingStream::Tls(_));
            let stream: BoxedStream = match stream {
                IncomingStream::Plain(stream) => Box::new(stream),
                IncomingStream::Tls(stream) => Box::new(stream),
            };
            let mut framed = Framed::new(stream, BytesCodec::new());
            framed.codec_mut().set_max_packet_length(*MAX_MESSAGE);
            let (a, mut b) = framed.split();
            sink = Some(Sink::TcpStream(a));
            while let Ok(Some(Ok(bytes))) = timeout(30_000, b.next()).await {
                if !self
                    .handle_tcp(&bytes, &mut sink, addr, key, ws, allow_online)
                    .await
                {
                    break;
                }
            }
        }
        if sink.is_none() {
            self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        }
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::message_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str) -> ResultType<(String, Option<sign::SecretKey>)> {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0)?;
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key: {}", key);
        }
        Ok((key, out_sk))
    }

    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        if let Some(network) = &self.inner.mask {
            match addr {
                SocketAddr::V4(v4_socket_addr) => {
                    return network.contains(*v4_socket_addr.ip());
                }

                SocketAddr::V6(v6_socket_addr) => {
                    if let Some(v4_addr) = v6_socket_addr.ip().to_ipv4() {
                        return network.contains(v4_addr);
                    }
                }
            }
        }
        false
    }
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let mut futs = Vec::new();
    let rs = Arc::new(Mutex::new(Vec::new()));
    for x in rs0.iter() {
        let mut host = x.to_owned();
        if !host.contains(':') {
            host = format!("{}:{}", host, config::RELAY_PORT);
        }
        let rs = rs.clone();
        let x = x.clone();
        futs.push(tokio::spawn(async move {
            if FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT)
                .await
                .is_ok()
            {
                rs.lock().await.push(x);
            }
        }));
    }
    join_all(futs).await;
    log::debug!("check_relay_servers");
    let rs = std::mem::take(&mut *rs.lock().await);
    if !rs.is_empty() {
        tx.send(Data::RelayServers(rs)).ok();
    }
}

// temp solution to solve udp socket failure
async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                 log::trace!("Recv {:?} of test_hbbs", msg_in);
                 last_time_recv = Instant::now();
              }
          }
        }
    }
}

#[inline]
async fn send_rk_res(
    reply: &mut Reply<'_>,
    addr: SocketAddr,
    res: register_pk_response::Result,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        ..Default::default()
    });
    reply.send(&msg_out, addr).await
}

async fn create_udp_listener(
    bind_addr: Option<IpAddr>,
    port: i32,
    rmem: usize,
) -> ResultType<FramedSocket> {
    if let Some(bind_addr) = bind_addr {
        let addr = SocketAddr::new(bind_addr, port as _);
        return FramedSocket::new_reuse(&addr, true, rmem).await;
    }
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

#[inline]
async fn create_tcp_listener(bind_addr: Option<IpAddr>, port: i32) -> ResultType<TcpListener> {
    let s = listen_tcp(bind_addr, port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

fn forward_message_target_node(message: &ForwardMessage) -> &str {
    message.target_node.as_str()
}

fn relay_refusal(reason: &str) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    let mut response = RelayResponse::new();
    response.refuse_reason = reason.to_owned();
    msg.set_relay_response(response);
    msg
}

fn relay_response_source_addr(response: &RelayResponse) -> SocketAddr {
    AddrMangle::decode(&response.socket_addr)
}

fn rewrite_federated_request_relay(msg: &mut RendezvousMessage, local_relay: &str) -> bool {
    let Some(rendezvous_message::Union::RequestRelay(request)) = msg.union.as_mut() else {
        return true;
    };
    if local_relay.is_empty() {
        return false;
    }
    request.relay_server = local_relay.to_owned();
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_message_kb_falls_back_and_caps() {
        assert_eq!(max_message_kb(""), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("0"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("abc"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("128"), 128);
        assert_eq!(max_message_kb("70000"), MAX_MESSAGE_KB_CAP);
    }

    #[test]
    fn relay_uuid_validation() {
        let uuid = "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12";
        assert_eq!(validate_relay_response(uuid, "relay.example"), Ok(()));
        assert_eq!(validate_relay_response("", ""), Ok(()));
        let max_len = "a".repeat(128);
        for value in [
            uuid,
            "E4C181D0-41C7-4AE6-8EF0-36581B6B2B12",
            "e4c181d041c74ae68ef036581b6b2b12",
            "01890a5d-ac96-774b-bcce-b302099a8057",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "a_b-c",
            max_len.as_str(),
        ] {
            assert_eq!(validate_relay_uuid(value), Ok(()), "rejected {value:?}");
        }
        let too_long = "a".repeat(129);
        for value in [
            "",
            "\r\nPING\r\n",
            "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12\n",
            "e4c181d0 41c7",
            "{e4c181d0-41c7-4ae6-8ef0-36581b6b2b12}",
            "e4c181d0\0",
            "é",
            too_long.as_str(),
        ] {
            assert!(validate_relay_uuid(value).is_err(), "accepted {value:?}");
            assert!(validate_relay_response(value, "relay.example").is_err());
        }
    }

    #[hbb_common::tokio::test]
    async fn udp_listener_uses_bind_address() {
        let bind_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let socket = create_udp_listener(Some(bind_addr), 0, 0).await.unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), bind_addr);
    }

    #[test]
    fn federated_request_relay_uses_target_local_relay() {
        let mut msg = RendezvousMessage::new();
        let mut request = RequestRelay::new();
        request.relay_server = "relay-a.example:21117".to_owned();
        msg.set_request_relay(request);
        assert!(rewrite_federated_request_relay(
            &mut msg,
            "relay-b.example:21117"
        ));
        match msg.union {
            Some(rendezvous_message::Union::RequestRelay(request)) => {
                assert_eq!(request.relay_server, "relay-b.example:21117");
            }
            _ => panic!("expected RequestRelay"),
        }
    }

    #[test]
    fn federated_request_relay_refused_without_local_relay() {
        let mut msg = RendezvousMessage::new();
        let mut request = RequestRelay::new();
        request.relay_server = "relay-a.example:21117".to_owned();
        msg.set_request_relay(request);
        assert!(!rewrite_federated_request_relay(&mut msg, ""));
    }

    #[test]
    fn online_states_use_left_to_right_bitmap() {
        assert!(encode_online_states(&[]).is_empty());
        assert_eq!(&encode_online_states(&[true])[..], &[0x80]);
        assert_eq!(&encode_online_states(&[false, true])[..], &[0x40]);
        assert_eq!(
            &encode_online_states(&[true, false, false, true, false, false, false, true])[..],
            &[0x91]
        );
        assert_eq!(
            &encode_online_states(&[true, false, false, false, false, false, false, false, true])[..],
            &[0x80, 0x80]
        );
    }

    #[test]
    fn relay_refusal_is_a_relay_response() {
        let msg = relay_refusal("peer offline");
        match msg.union {
            Some(rendezvous_message::Union::RelayResponse(response)) => {
                assert_eq!(response.refuse_reason, "peer offline");
            }
            _ => panic!("relay refusal must be a RelayResponse"),
        }
    }

    #[test]
    fn peer_reachability_requires_fresh_registration_and_addr() {
        let mut peer = Peer::default();
        assert!(!peer.is_reachable());
        peer.last_reg_time = Instant::now();
        assert!(!peer.is_reachable());
        peer.socket_addr = "192.0.2.10:21116".parse().unwrap();
        assert!(peer.is_reachable());
        peer.socket_addr = "0.0.0.0:0".parse().unwrap();
        assert!(!peer.is_reachable());
        peer.socket_addr = "[::]:21116".parse().unwrap();
        assert!(!peer.is_reachable());
        peer.socket_addr = "192.0.2.10:0".parse().unwrap();
        assert!(!peer.is_reachable());
        peer.socket_addr = "192.0.2.10:21116".parse().unwrap();
        peer.last_reg_time = Instant::now() - Duration::from_millis(PEER_REG_TIMEOUT_MS as u64);
        assert!(!peer.is_reachable());
    }

    #[test]
    fn relay_response_route_uses_encoded_source_address() {
        let response = RelayResponse {
            socket_addr: vec![
                0x2c, 0xc5, 0x06, 0x0c, 0xb2, 0x2e, 0xc3, 0x13, 0x37, 0x83, 0x01,
            ]
            .into(),
            ..Default::default()
        };
        assert_eq!(
            relay_response_source_addr(&response),
            "222.131.66.42:48937".parse().unwrap()
        );
    }

    #[test]
    fn to_source_forward_uses_route_target_node() {
        let route = ForwardMessage {
            kind: ForwardKind::ToSource,
            source_node: "A".to_owned(),
            target_node: "B".to_owned(),
            source_addr: String::new(),
            target_id: String::new(),
            source_relay: String::new(),
            payload: Vec::new(),
        };
        assert_eq!(forward_message_target_node(&route), "B");
    }

    #[hbb_common::tokio::test]
    async fn punch_reqs_bounded() {
        let max = *PUNCH_REQ_MAX;
        // 31 ids keep every request just outside the 30-entry dedupe window;
        // one request at least, so MAX_PUNCH_REQUESTS=0 is exercised too
        for i in 0..(max * 2).max(1) {
            record_punch_req(
                "1.2.3.4".to_owned(),
                "5.6.7.8".to_owned(),
                format!("peer{}", i % 31),
            )
            .await;
        }
        let lock = PUNCH_REQS.lock().await;
        assert_eq!(lock.len(), max);
        if max > 0 {
            // the oldest half is evicted and the newest kept
            assert_eq!(lock.front().unwrap().to_id, format!("peer{}", max % 31));
            assert_eq!(
                lock.back().unwrap().to_id,
                format!("peer{}", (max * 2 - 1) % 31)
            );
        }
    }
}
