use async_speed_limit::Limiter;
use async_trait::async_trait;
use hbb_common::{
    allow_err, anyhow, bail,
    bytes::{Bytes, BytesMut},
    futures_util::{sink::SinkExt, stream::StreamExt},
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    sleep,
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UnixStream},
        sync::{Mutex, RwLock},
        time::{interval, Duration},
    },
    ResultType,
};
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, HashSet},
    io::prelude::*,
    io::Error,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use crate::quic_relay::{self, IpPreference};
use crate::service::{self, ServiceCode, ServiceRequest, ServiceTarget};
use quinn::SendDatagramError;

type Usage = (usize, usize, usize, usize);
/// 等待配对的连接连同它的代次，用于区分同 ID 的新旧等待者。
type WaitingPeer = (Arc<()>, Box<dyn StreamTrait>);

lazy_static::lazy_static! {
    static ref PEERS: Mutex<HashMap<String, WaitingPeer>> = Default::default();
    static ref USAGE: RwLock<HashMap<String, Usage>> = Default::default();
    static ref BLACKLIST: RwLock<HashSet<String>> = Default::default();
    static ref BLOCKLIST: RwLock<HashSet<String>> = Default::default();
}

static DOWNGRADE_THRESHOLD_100: AtomicUsize = AtomicUsize::new(66); // 0.66
static DOWNGRADE_START_CHECK: AtomicUsize = AtomicUsize::new(1_800_000); // in ms
static LIMIT_SPEED: AtomicUsize = AtomicUsize::new(32 * 1024 * 1024); // in bit/s
static TOTAL_BANDWIDTH: AtomicUsize = AtomicUsize::new(1024 * 1024 * 1024); // in bit/s
static SINGLE_BANDWIDTH: AtomicUsize = AtomicUsize::new(128 * 1024 * 1024); // in bit/s
/// 只有开启配对的 relay 请求是本服务自己的帧；配对后该腿放开到传输默认上限。
const MAX_RELAY_REQUEST_LEN: usize = 128 << 10;
/// 写超时：对端不读时不能把整条转发任务挂死。
const RELAY_WRITE_TIMEOUT_MS: u64 = 30_000;
const BLACKLIST_FILE: &str = "blacklist.txt";
const BLOCKLIST_FILE: &str = "blocklist.txt";
/// TLS 握手超时。握手阶段不受帧读取超时保护。
const TLS_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    Tcp,
    WebSocket,
    Tls,
    Quic,
}

#[derive(Clone)]
pub(crate) struct UpstreamConfig {
    pub(crate) quic_addr: String,
    pub(crate) tcp_addr: String,
    pub(crate) pin: Option<[u8; 32]>,
    pub(crate) sni: String,
    pub(crate) ipv6: IpPreference,
}

pub(crate) struct RelayOptions {
    pub(crate) key: String,
    pub(crate) token_secret: String,
    pub(crate) upstream: UpstreamConfig,
    pub(crate) services: HashMap<String, ServiceTarget>,
    pub(crate) service_timeout: Duration,
}

#[derive(Clone)]
struct QuicListenerConfig {
    enabled: bool,
    bind: Option<IpAddr>,
    port: u16,
    /// `RELAY_QUIC_EXTRA_PORTS`：同一进程额外监听的 QUIC 端口，与 `port` 共用配对表和证书。
    extra_ports: Vec<u16>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
}

#[tokio::main(flavor = "multi_thread")]
pub async fn start_with_bind(bind_addr: Option<IpAddr>, port: &str, key: &str) -> ResultType<()> {
    load_blocklists().await;
    let port: u16 = port.parse()?;
    log::info!("Listening on tcp :{}", port);
    log::info!("Listening on websocket :{}", port + 2);
    let key = get_server_sk(key)?;
    let (options, quic) = build_runtime_options(bind_addr, port, key)?;
    check_params();
    let limiter = Limiter::new(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
    let listen_signal = crate::common::listen_signal();
    tokio::select!(
        res = run_tcp_loop(bind_addr, port, options.clone(), limiter.clone()) => res,
        res = run_quic_loop(quic, options, limiter) => res,
        res = listen_signal => res,
    )
}

async fn load_blocklists() {
    load_ip_list(BLACKLIST_FILE, &BLACKLIST).await;
    load_ip_list(BLOCKLIST_FILE, &BLOCKLIST).await;
}

async fn load_ip_list(file_name: &str, list: &RwLock<HashSet<String>>) {
    if let Ok(mut file) = std::fs::File::open(file_name) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            for line in contents.lines() {
                if let Some(ip) = line.trim().split(' ').next() {
                    list.write().await.insert(ip.to_owned());
                }
            }
        }
    }
    log::info!("#{}: {}", file_name, list.read().await.len());
}

fn build_runtime_options(
    bind_addr: Option<IpAddr>,
    port: u16,
    key: String,
) -> ResultType<(Arc<RelayOptions>, QuicListenerConfig)> {
    let upstream_tcp = crate::common::get_arg("RELAY_UPSTREAM");
    let upstream_quic = crate::common::get_arg("RELAY_UPSTREAM_QUIC");
    let token_secret = crate::common::get_arg("RELAY_BOT_TOKEN_SECRET");
    let quic_enabled = parse_flag("RELAY_QUIC");
    let pin = quic_relay::parse_pin(&crate::common::get_arg("RELAY_UPSTREAM_QUIC_PIN"))?;
    let auth = crate::common::get_arg("RELAY_UPSTREAM_QUIC_AUTH");
    let fallback_on_auth_error = parse_flag("RELAY_UPSTREAM_QUIC_FALLBACK_ON_AUTH_ERROR");
    if (quic_enabled || !upstream_quic.is_empty()) && token_secret.is_empty() {
        bail!("RELAY_BOT_TOKEN_SECRET is required when QUIC relay is enabled");
    }
    // TLS relay 监听同样靠 bot token 区分客户端；空密钥会让 token 可被任意生成。
    let tls_configured = !crate::common::get_arg("RELAY_TLS_CERT").trim().is_empty()
        || !crate::common::get_arg("RELAY_TLS_KEY").trim().is_empty();
    if tls_configured && token_secret.is_empty() {
        bail!("RELAY_BOT_TOKEN_SECRET is required when the TLS relay listener is enabled");
    }
    if !auth.is_empty() && auth != "pin" {
        bail!("RELAY_UPSTREAM_QUIC_AUTH only supports pin in v1");
    }
    if !upstream_quic.is_empty() && pin.is_none() {
        bail!("RELAY_UPSTREAM_QUIC_PIN is required when RELAY_UPSTREAM_QUIC is set");
    }
    if fallback_on_auth_error {
        bail!("RELAY_UPSTREAM_QUIC_FALLBACK_ON_AUTH_ERROR is not supported in v1");
    }
    let services = service::parse_targets(&crate::common::get_arg("RELAY_SERVICES"))?;
    let service_timeout =
        parse_service_timeout(&crate::common::get_arg("RELAY_SERVICE_TIMEOUT_MS"))?;
    let has_upstream = !upstream_tcp.is_empty() || !upstream_quic.is_empty();
    if !services.is_empty() && has_upstream {
        log::info!("RELAY_SERVICES takes precedence over the upstream for declared service IDs");
    }
    if !services.is_empty() && token_secret.is_empty() {
        bail!("RELAY_BOT_TOKEN_SECRET is required when RELAY_SERVICES is configured");
    }
    for (name, target) in &services {
        match target {
            ServiceTarget::Unix(path) => {
                log::info!("Service {}: unix:{}", name, path.display());
            }
            ServiceTarget::Tcp(addr) => log::info!("Service {}: tcp:{}", name, addr),
        }
    }
    validate_role(&upstream_tcp, &upstream_quic)?;
    let sni = crate::common::get_arg("RELAY_UPSTREAM_QUIC_SNI");
    let ipv6 = IpPreference::from_arg(&crate::common::get_arg("RELAY_UPSTREAM_IPV6"));
    if !upstream_quic.is_empty() {
        log::info!(
            "Relay upstream quic: {} (sni={}, ipv6={:?}, auth=pin)",
            upstream_quic,
            sni,
            ipv6
        );
    }
    let options = Arc::new(RelayOptions {
        key,
        token_secret,
        upstream: UpstreamConfig {
            quic_addr: upstream_quic,
            tcp_addr: upstream_tcp,
            pin,
            sni,
            ipv6,
        },
        services,
        service_timeout,
    });
    let quic_port = crate::common::get_arg("RELAY_QUIC_PORT")
        .parse::<u16>()
        .ok()
        .filter(|value| *value > 0)
        .unwrap_or(port);
    let config = QuicListenerConfig {
        enabled: quic_enabled,
        bind: parse_quic_bind(&crate::common::get_arg("RELAY_QUIC_BIND"))?.or(bind_addr),
        port: quic_port,
        extra_ports: parse_quic_extra_ports(
            &crate::common::get_arg("RELAY_QUIC_EXTRA_PORTS"),
            quic_port,
        )?,
        cert: path_arg("RELAY_QUIC_CERT"),
        key: path_arg("RELAY_QUIC_KEY"),
    };
    Ok((options, config))
}

/// 解析逗号分隔的额外 QUIC 端口。配错时拒绝启动，不静默忽略。
fn parse_quic_extra_ports(value: &str, primary: u16) -> ResultType<Vec<u16>> {
    let mut ports = Vec::new();
    for item in value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let port = item
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or_else(|| anyhow::anyhow!("invalid RELAY_QUIC_EXTRA_PORTS entry: {item}"))?;
        if port == primary || ports.contains(&port) {
            bail!("duplicate QUIC port in RELAY_QUIC_EXTRA_PORTS: {port}");
        }
        ports.push(port);
    }
    Ok(ports)
}

fn parse_service_timeout(value: &str) -> ResultType<Duration> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(Duration::from_millis(3_000));
    }
    let millis = value
        .parse::<u64>()
        .map_err(|_| anyhow::anyhow!("invalid RELAY_SERVICE_TIMEOUT_MS: {value}"))?;
    if !(100..=30_000).contains(&millis) {
        bail!("RELAY_SERVICE_TIMEOUT_MS must be within 100..=30000");
    }
    Ok(Duration::from_millis(millis))
}

fn validate_role(upstream_tcp: &str, upstream_quic: &str) -> ResultType<()> {
    match crate::common::get_arg("RELAY_ROLE")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "standalone" => Ok(()),
        "master" if upstream_tcp.is_empty() && upstream_quic.is_empty() => Ok(()),
        "master" => bail!("RELAY_ROLE=master must not configure an upstream"),
        "edge" if !upstream_tcp.is_empty() || !upstream_quic.is_empty() => Ok(()),
        "edge" => bail!("RELAY_ROLE=edge requires an upstream"),
        role => bail!("invalid RELAY_ROLE: {role}"),
    }
}

async fn run_tcp_loop(
    bind_addr: Option<IpAddr>,
    port: u16,
    options: Arc<RelayOptions>,
    limiter: Limiter,
) -> ResultType<()> {
    let tls = crate::control_tls::from_env(
        "RELAY_TLS_PORT",
        "RELAY_TLS_CERT",
        "RELAY_TLS_KEY",
        crate::control_tls::DEFAULT_RELAY_TLS_PORT,
    )?;
    loop {
        log::info!("Start");
        let listener_tls = match tls.as_ref() {
            Some(tls) => Some(crate::common::listen_tcp(bind_addr, tls.port).await?),
            None => None,
        };
        if let Some(listener) = listener_tls.as_ref() {
            log::info!("Listening on tcp {} for TLS relay", listener.local_addr()?);
        }
        io_loop(
            crate::common::listen_tcp(bind_addr, port).await?,
            crate::common::listen_tcp(bind_addr, port + 2).await?,
            crate::common::listen_console(bind_addr, port).await?,
            listener_tls,
            tls.as_ref(),
            options.clone(),
            limiter.clone(),
        )
        .await;
    }
}

async fn run_quic_loop(
    config: QuicListenerConfig,
    options: Arc<RelayOptions>,
    limiter: Limiter,
) -> ResultType<()> {
    if !config.enabled {
        return std::future::pending().await;
    }
    let quic = loop {
        match quic_relay::QuicListener::new(config.cert.clone(), config.key.clone()) {
            Ok(quic) => break Arc::new(quic),
            Err(err) => log::error!("quic listener failed: {}", err),
        }
        sleep(1.).await;
    };
    let mut listeners = tokio::task::JoinSet::new();
    for port in std::iter::once(config.port).chain(config.extra_ports.iter().copied()) {
        let quic = quic.clone();
        let options = options.clone();
        let limiter = limiter.clone();
        listeners.spawn(async move {
            loop {
                if let Err(err) = quic
                    .serve(config.bind, port, options.clone(), limiter.clone())
                    .await
                {
                    log::error!("quic listener on udp/{} failed: {}", port, err);
                }
                sleep(1.).await;
            }
        });
    }
    while let Some(result) = listeners.join_next().await {
        if let Err(err) = result {
            log::error!("quic listener task stopped: {}", err);
        }
    }
    bail!("all quic listeners stopped")
}

fn parse_flag(name: &str) -> bool {
    matches!(
        crate::common::get_arg(name)
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "y" | "yes" | "true"
    )
}

fn path_arg(name: &str) -> Option<PathBuf> {
    let value = crate::common::get_arg(name);
    if value.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(value))
    }
}

fn parse_quic_bind(value: &str) -> ResultType<Option<IpAddr>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let value = if value.starts_with('[') {
        value
            .split(']')
            .next()
            .map(|value| value.trim_start_matches('['))
            .unwrap_or(value)
    } else if value.matches(':').count() > 1 {
        value
    } else {
        value.split(':').next().unwrap_or(value)
    };
    Ok(Some(value.parse().map_err(|_| {
        anyhow::anyhow!("invalid RELAY_QUIC_BIND: {value}")
    })?))
}

fn check_params() {
    let tmp = crate::common::get_arg("DOWNGRADE_THRESHOLD")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        DOWNGRADE_THRESHOLD_100.store((tmp * 100.) as _, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_THRESHOLD: {}",
        DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
    );
    let tmp = crate::common::get_arg("DOWNGRADE_START_CHECK")
        .parse::<usize>()
        .unwrap_or(0);
    if tmp > 0 {
        DOWNGRADE_START_CHECK.store(tmp * 1000, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_START_CHECK: {}s",
        DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000
    );
    let tmp = crate::common::get_arg("LIMIT_SPEED")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        LIMIT_SPEED.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "LIMIT_SPEED: {}Mb/s",
        LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("TOTAL_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        TOTAL_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }

    log::info!(
        "TOTAL_BANDWIDTH: {}Mb/s",
        TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("SINGLE_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        SINGLE_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "SINGLE_BANDWIDTH: {}Mb/s",
        SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    )
}

async fn check_cmd(cmd: &str, limiter: Limiter) -> String {
    use std::fmt::Write;

    let mut res = "".to_owned();
    let mut fds = cmd.trim().split(' ');
    match fds.next() {
        Some("h") => {
            res = format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                "blacklist-add(ba) <ip>",
                "blacklist-remove(br) <ip>",
                "blacklist(b) <ip>",
                "blocklist-add(Ba) <ip>",
                "blocklist-remove(Br) <ip>",
                "blocklist(B) <ip>",
                "downgrade-threshold(dt) [value]",
                "downgrade-start-check(t) [value(second)]",
                "limit-speed(ls) [value(Mb/s)]",
                "total-bandwidth(tb) [value(Mb/s)]",
                "single-bandwidth(sb) [value(Mb/s)]",
                "usage(u)"
            )
        }
        Some("blacklist-add" | "ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLACKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
        Some("blacklist-remove" | "br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLACKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLACKLIST.write().await.remove(ip);
                    }
                }
            }
        }
        Some("blacklist" | "b") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLACKLIST.read().await.get(ip).is_some());
            } else {
                for ip in BLACKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("blocklist-add" | "Ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLOCKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
        Some("blocklist-remove" | "Br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLOCKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLOCKLIST.write().await.remove(ip);
                    }
                }
            }
        }
        Some("blocklist" | "B") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLOCKLIST.read().await.get(ip).is_some());
            } else {
                for ip in BLOCKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("downgrade-threshold" | "dt") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        DOWNGRADE_THRESHOLD_100.store((v * 100.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}\n",
                    DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
                );
            }
        }
        Some("downgrade-start-check" | "t") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<usize>() {
                    if v > 0 {
                        DOWNGRADE_START_CHECK.store(v * 1000, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!("{}s\n", DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000);
            }
        }
        Some("limit-speed" | "ls") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        LIMIT_SPEED.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("total-bandwidth" | "tb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        TOTAL_BANDWIDTH.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                        limiter.set_speed_limit(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("single-bandwidth" | "sb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        SINGLE_BANDWIDTH.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("usage" | "u") => {
            let mut tmp: Vec<(String, Usage)> = USAGE
                .read()
                .await
                .iter()
                .map(|x| (x.0.clone(), *x.1))
                .collect();
            tmp.sort_by(|a, b| ((b.1).1).partial_cmp(&(a.1).1).unwrap());
            for (ip, (elapsed, total, highest, speed)) in tmp {
                if elapsed == 0 {
                    continue;
                }
                let _ = writeln!(
                    res,
                    "{}: {}s {:.2}MB {}kb/s {}kb/s {}kb/s",
                    ip,
                    elapsed / 1000,
                    total as f64 / 1024. / 1024. / 8.,
                    highest,
                    total / elapsed,
                    speed
                );
            }
        }
        _ => {}
    }
    res
}

async fn io_loop(
    listener: TcpListener,
    listener2: TcpListener,
    listener_console: Option<TcpListener>,
    listener_tls: Option<TcpListener>,
    tls: Option<&crate::control_tls::ControlTls>,
    options: Arc<RelayOptions>,
    limiter: Limiter,
) {
    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &options, &limiter, Transport::Tcp)
                            .await;
                    }
                    Err(err) => {
                       log::error!("listener.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = listener2.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(
                            stream,
                            addr,
                            &options,
                            &limiter,
                            Transport::WebSocket,
                        )
                        .await;
                    }
                    Err(err) => {
                       log::error!("listener2.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = crate::common::accept_or_pending(listener_console.as_ref()) => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &options, &limiter, Transport::Tcp)
                            .await;
                    }
                    Err(err) => {
                       log::error!("console listener.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = crate::common::accept_or_pending(listener_tls.as_ref()) => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        if let Some(tls) = tls {
                            handle_connection_tls(
                                stream,
                                addr,
                                &options,
                                &limiter,
                                tls.acceptor.clone(),
                            )
                            .await;
                        }
                    }
                    Err(err) => {
                       log::error!("TLS listener.accept failed: {}", err);
                       break;
                    }
                }
            }
        }
    }
}

async fn handle_connection(
    stream: TcpStream,
    addr: SocketAddr,
    options: &Arc<RelayOptions>,
    limiter: &Limiter,
    transport: Transport,
) {
    let ip = hbb_common::try_into_v4(addr).ip();
    if transport != Transport::WebSocket && ip.is_loopback() {
        let limiter = limiter.clone();
        tokio::spawn(async move {
            let mut stream = stream;
            let mut buffer = [0; 1024];
            if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                    let res = check_cmd(data, limiter).await;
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
    let ip = ip.to_string();
    if BLOCKLIST.read().await.get(&ip).is_some() {
        log::info!("{} blocked", ip);
        return;
    }
    let options = options.clone();
    let limiter = limiter.clone();
    tokio::spawn(async move {
        allow_err!(make_pair(stream, addr, options, limiter, transport).await);
    });
}

/// TLS 入口：先完成握手，再复用明文路径的帧处理。
async fn handle_connection_tls(
    stream: TcpStream,
    addr: SocketAddr,
    options: &Arc<RelayOptions>,
    limiter: &Limiter,
    acceptor: tokio_rustls::TlsAcceptor,
) {
    let ip = hbb_common::try_into_v4(addr).ip();
    if BLOCKLIST.read().await.get(&ip.to_string()).is_some() {
        log::info!("{} blocked", ip);
        return;
    }
    let options = options.clone();
    let limiter = limiter.clone();
    tokio::spawn(async move {
        allow_err!(make_pair_tls(stream, addr, options, limiter, acceptor).await);
    });
}

async fn make_pair_tls(
    stream: TcpStream,
    addr: SocketAddr,
    options: Arc<RelayOptions>,
    limiter: Limiter,
    acceptor: tokio_rustls::TlsAcceptor,
) -> ResultType<()> {
    bound_send_buffer(&stream);
    let stream = match timeout(TLS_HANDSHAKE_TIMEOUT_MS, acceptor.accept(stream)).await {
        Ok(result) => result?,
        Err(_) => {
            log::debug!(
                "TLS handshake with {} timed out after {}ms",
                addr,
                TLS_HANDSHAKE_TIMEOUT_MS
            );
            return Ok(());
        }
    };
    make_pair_(
        FramedStream::from(stream, addr),
        addr,
        &options,
        limiter,
        Transport::Tls,
    )
    .await;
    Ok(())
}

pub(crate) async fn is_blocked(ip: IpAddr) -> bool {
    BLOCKLIST.read().await.get(&ip.to_string()).is_some()
}

/// 单条 relay 腿的发送缓冲上限。
///
/// 内核默认把 `SO_SNDBUF` 自动调到数 MB，`send` 只要把数据塞进这个缓冲就返回，
/// 于是 relay 自己成了一个几秒深的队列：10 Mbps 链路上 4 MB 缓冲等于 3.2 秒的排队
/// 延迟，而这正是 TestDelay 看到的“网络抖动”。1 MiB 在 200 ms RTT 下对应约
/// 40 Mbps 的吞吐上限，覆盖当前最高码率；20 ms RTT 下是 400 Mbps。
///
/// 只在 TCP 腿生效；QUIC 腿由 `quic_relay.rs` 的 `send_window` 约束。
const RELAY_SEND_BUFFER: usize = 1024 * 1024;

fn bound_send_buffer(stream: &TcpStream) {
    let sock = socket2::SockRef::from(stream);
    if let Err(err) = sock.set_send_buffer_size(RELAY_SEND_BUFFER) {
        log::debug!("Failed to bound relay send buffer: {err}");
    }
}

async fn make_pair(
    stream: TcpStream,
    mut addr: SocketAddr,
    options: Arc<RelayOptions>,
    limiter: Limiter,
    transport: Transport,
) -> ResultType<()> {
    bound_send_buffer(&stream);
    if transport == Transport::WebSocket {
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
                if let Ok(ip) = ip.parse() {
                    addr = SocketAddr::new(ip, addr.port());
                }
            }
            Ok(response)
        };
        // 上限保持 tungstenite 默认值：配对后这条腿要承载会话数据，
        // 而 0.17 无法在握手后调整消息上限。
        let ws_stream = timeout(
            30_000,
            tokio_tungstenite::accept_hdr_async_with_config(stream, callback, None),
        )
        .await??;
        make_pair_(ws_stream, addr, &options, limiter, Transport::WebSocket).await;
    } else {
        make_pair_(
            FramedStream::from(stream, addr),
            addr,
            &options,
            limiter,
            transport,
        )
        .await;
    }
    Ok(())
}

pub(crate) async fn make_pair_(
    mut stream: impl StreamTrait,
    addr: SocketAddr,
    options: &RelayOptions,
    limiter: Limiter,
    transport: Transport,
) {
    let mut stream = stream;
    stream.set_max_packet_length(MAX_RELAY_REQUEST_LEN);
    let Some(Ok(bytes)) = timeout(30_000, stream.recv()).await.ok().flatten() else {
        return;
    };
    if service::is_service_frame(&bytes) {
        handle_service_frame(stream, addr, options, limiter, bytes, transport).await;
        return;
    }
    let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) else {
        return;
    };
    let Some(rendezvous_message::Union::RequestRelay(request)) = msg_in.union else {
        return;
    };
    let is_bot = request.token.starts_with(quic_relay::BOT_TOKEN_PREFIX);
    if !authorize_request(&mut stream, &request, options, transport, addr, is_bot) {
        return;
    }
    if is_bot && !options.upstream.quic_addr.is_empty() || !options.upstream.tcp_addr.is_empty() {
        relay_upstream(stream, addr, options, limiter, bytes, is_bot, transport).await;
        return;
    }
    if !request.uuid.is_empty() {
        relay_local(stream, addr, limiter, request.uuid, transport).await;
    }
}

fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Tcp => "tcp",
        Transport::WebSocket => "websocket",
        Transport::Tls => "tls",
        Transport::Quic => "quic",
    }
}

fn authorize_request(
    stream: &mut impl StreamTrait,
    request: &RequestRelay,
    options: &RelayOptions,
    transport: Transport,
    addr: SocketAddr,
    is_bot: bool,
) -> bool {
    if !options.key.is_empty() && request.licence_key != options.key {
        log::warn!("Relay authentication failed from {} - invalid key", addr);
        return false;
    }
    if is_bot && !quic_relay::verify_bot_token(&request.token, &request.uuid, &options.token_secret)
    {
        log::warn!(
            "Relay authentication failed from {} - invalid bot token",
            addr
        );
        stream.close_auth_failed();
        return false;
    }
    // QUIC 腿对普通客户端放行：上面的 licence_key 校验已覆盖 TCP 腿的全部认证，
    // 传输层换成 QUIC 不改变授权边界。TLS 腿仍只给 bot。
    if matches!(transport, Transport::Tls) && !is_bot {
        log::warn!(
            "Relay {} request from {} is missing bot token",
            transport_name(transport),
            addr
        );
        stream.close_auth_failed();
        return false;
    }
    true
}

async fn relay_upstream(
    mut stream: impl StreamTrait,
    addr: SocketAddr,
    options: &RelayOptions,
    limiter: Limiter,
    bytes: BytesMut,
    quic_ok: bool,
    inbound: Transport,
) {
    let Some((mut peer, transport, fallback)) =
        open_upstream(options, quic_ok, &mut stream, addr).await
    else {
        return;
    };
    log::info!(
        "Relay upstream transport={} inbound={} fallback={} for {}",
        transport,
        transport_name(inbound),
        fallback,
        addr
    );
    match timeout(RELAY_WRITE_TIMEOUT_MS, peer.send_raw(bytes.freeze())).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            log::warn!("failed to send relay request upstream: {}", err);
            return;
        }
        Err(_) => {
            log::warn!("sending relay request upstream timed out");
            return;
        }
    }
    relay_pair(stream, &mut peer, addr, limiter).await;
}

async fn open_upstream(
    options: &RelayOptions,
    quic_ok: bool,
    stream: &mut impl StreamTrait,
    addr: SocketAddr,
) -> Option<(Box<dyn StreamTrait>, &'static str, &'static str)> {
    let mut fallback = "none";
    if quic_ok && !options.upstream.quic_addr.is_empty() {
        let Some(pin) = options.upstream.pin else {
            log::warn!("relay upstream pin is missing");
            stream.close_auth_failed();
            return None;
        };
        match quic_relay::connect_upstream(
            &options.upstream.quic_addr,
            &options.upstream.sni,
            pin,
            options.upstream.ipv6,
        )
        .await
        {
            Ok(upstream) => return Some((Box::new(upstream), "quic", fallback)),
            Err(err) if err.is_auth() => {
                log::warn!("relay upstream authentication failed: {}", err);
                stream.close_auth_failed();
                return None;
            }
            Err(err) => {
                log::warn!("relay upstream quic unavailable: {}", err);
                if options.upstream.ipv6 == IpPreference::Only {
                    return None;
                }
                fallback = "network";
            }
        }
    }
    if options.upstream.tcp_addr.is_empty() {
        log::warn!("no relay upstream available for {}", addr);
        return None;
    }
    match FramedStream::new(&options.upstream.tcp_addr, None, 5_000).await {
        Ok(upstream) => Some((Box::new(upstream), "tcp", fallback)),
        Err(err) => {
            log::warn!(
                "failed to connect relay upstream {}: {}",
                options.upstream.tcp_addr,
                err
            );
            None
        }
    }
}

fn is_edge(options: &RelayOptions) -> bool {
    !options.upstream.tcp_addr.is_empty() || !options.upstream.quic_addr.is_empty()
}

/// 服务首包：edge 转发到 upstream，master 接到本地服务后进入字节转发。
async fn handle_service_frame(
    mut stream: impl StreamTrait,
    addr: SocketAddr,
    options: &RelayOptions,
    limiter: Limiter,
    bytes: BytesMut,
    inbound: Transport,
) {
    let Some(request) = ServiceRequest::parse(&bytes) else {
        log::warn!("Invalid service frame from {}", addr);
        return;
    };
    if request.version > service::VERSION {
        log::warn!(
            "Service {} version {} is newer than supported {}",
            request.service_id,
            request.version,
            service::VERSION
        );
        send_service_result(&mut stream, &request, ServiceCode::UnsupportedVersion).await;
        return;
    }
    if !service::verify(&options.token_secret, &request) {
        log::warn!(
            "Service {} from {} failed admission",
            request.service_id,
            addr
        );
        send_service_result(&mut stream, &request, ServiceCode::Denied).await;
        stream.close_auth_failed();
        return;
    }
    // 本地声明的服务优先。叶子可以既转发 upstream 又提供本地出口，
    // 同名的服务以本站点声明为准。
    if let Some(target) = options.services.get(&request.service_id) {
        match connect_local_service(target, options.service_timeout).await {
            Ok(mut peer) => {
                // 设备自报身份仅用于审计；查不到时保留来源地址。
                match &request.client_info {
                    Some(info) => log::info!(
                        "Service {} from {} is connected device={} hdid={}",
                        request.service_id,
                        addr,
                        info.peer_id,
                        if info.hdid.is_empty() {
                            "unknown"
                        } else {
                            &info.hdid
                        }
                    ),
                    None => log::info!(
                        "Service {} from {} is connected device=unknown",
                        request.service_id,
                        addr
                    ),
                }
                send_service_result(&mut stream, &request, ServiceCode::Ok).await;
                relay_pair(stream, &mut peer, addr, limiter).await;
            }
            Err(err) => {
                log::warn!(
                    "Service {} local target is unavailable: {:#}",
                    request.service_id,
                    err
                );
                send_service_result(&mut stream, &request, ServiceCode::Unavailable).await;
            }
        }
        return;
    }
    if is_edge(options) {
        let Some((mut peer, transport, fallback)) =
            open_upstream(options, true, &mut stream, addr).await
        else {
            send_service_result(&mut stream, &request, ServiceCode::Unavailable).await;
            return;
        };
        log::info!(
            "Service {} transport={} inbound={} fallback={} for {}",
            request.service_id,
            transport,
            transport_name(inbound),
            fallback,
            addr
        );
        if let Err(err) = peer.send_raw(bytes.freeze()).await {
            log::warn!("Failed to forward service request upstream: {}", err);
            return;
        }
        relay_pair(stream, &mut peer, addr, limiter).await;
        return;
    }
    log::info!(
        "Service {} is not configured on this relay ({})",
        request.service_id,
        addr
    );
    send_service_result(&mut stream, &request, ServiceCode::NotFound).await;
}

async fn send_service_result(
    stream: &mut impl StreamTrait,
    request: &ServiceRequest,
    code: ServiceCode,
) {
    let result = service::ServiceResult {
        version: request.version,
        request_id: request.request_id,
        code,
    };
    if let Err(err) = stream.send_raw(result.encode()).await {
        log::warn!(
            "Failed to send service result {} to {}: {}",
            code.label(),
            request.service_id,
            err
        );
    }
}

async fn connect_local_service(
    target: &ServiceTarget,
    connect_timeout: Duration,
) -> ResultType<Box<dyn StreamTrait>> {
    let millis = u64::try_from(connect_timeout.as_millis()).unwrap_or(u64::MAX);
    match target {
        ServiceTarget::Unix(path) => {
            let stream = match timeout(millis, UnixStream::connect(path)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    return Err(anyhow::anyhow!(
                        "connect {} failed: {}",
                        path.display(),
                        err
                    ))
                }
                Err(_) => return Err(anyhow::anyhow!("connect {} timed out", path.display())),
            };
            // FramedStream 的 SocketAddr 只是元数据，Unix socket 没有地址，仅占位。
            Ok(Box::new(FramedStream::from(
                stream,
                SocketAddr::from(([127, 0, 0, 1], 0)),
            )))
        }
        ServiceTarget::Tcp(addr) => Ok(Box::new(FramedStream::new(addr, None, millis).await?)),
    }
}

async fn relay_local(
    stream: impl StreamTrait,
    addr: SocketAddr,
    limiter: Limiter,
    uuid: String,
    transport: Transport,
) {
    let stream = stream;
    let mut peers = PEERS.lock().await;
    if let Some((_, mut peer)) = peers.remove(&uuid) {
        drop(peers);
        log::info!(
            "Relayrequest {} from {} transport={} got paired",
            uuid,
            addr,
            transport_name(transport)
        );
        relay_pair(stream, &mut peer, addr, limiter).await;
    } else {
        log::info!(
            "New relay request {} from {} transport={}",
            uuid,
            addr,
            transport_name(transport)
        );
        let generation = Arc::new(());
        peers.insert(uuid.clone(), (generation.clone(), Box::new(stream)));
        drop(peers);
        sleep(30.).await;
        expire_waiter(&mut *PEERS.lock().await, &uuid, &generation);
    }
}

/// 只在等待者仍是同一个代次时移除，避免超时删掉复用同一 ID 的新连接。
fn expire_waiter(peers: &mut HashMap<String, WaitingPeer>, id: &str, generation: &Arc<()>) {
    let current = peers.get(id).map(|(current, _)| Arc::ptr_eq(current, generation));
    if current == Some(true) {
        peers.remove(id);
    }
}

pub(crate) async fn relay_pair(
    mut stream: impl StreamTrait,
    peer: &mut Box<dyn StreamTrait>,
    addr: SocketAddr,
    limiter: Limiter,
) {
    let id = format!("{}:{}", addr.ip(), addr.port());
    USAGE.write().await.insert(id.clone(), Default::default());
    if !stream.is_ws() && !peer.is_ws() {
        peer.set_raw();
        stream.set_raw();
        log::info!("Both are raw");
    } else {
        // 配对后这条腿承载会话数据，不再受 relay 请求的上限约束。
        peer.set_max_packet_length(usize::MAX);
        stream.set_max_packet_length(usize::MAX);
    }
    if let Err(err) = relay(addr, &mut stream, peer, limiter, id.clone()).await {
        log::info!("Relay of {} closed: {}", addr, err);
    } else {
        log::info!("Relay of {} closed", addr);
    }
    USAGE.write().await.remove(&id);
}

/// 转发一条 relay datagram。
///
/// 单端没有 datagram 能力时静默丢弃：该端走 legacy stream，由发送侧按自己的超时重传。
/// `TooLarge` 说明协商 MTU 与实际不符，只告警一次；其余错误记 debug，避免 KCP
/// 高频发送时刷日志。
fn forward_datagram(
    addr: SocketAddr,
    direction: &str,
    bytes: BytesMut,
    target: Option<&crate::quic_relay::DatagramHandle>,
    logged_too_large: &mut bool,
) {
    let Some(target) = target else {
        return;
    };
    match target.send(bytes.freeze()) {
        Ok(()) => {}
        Err(SendDatagramError::TooLarge) => {
            if !*logged_too_large {
                *logged_too_large = true;
                log::warn!(
                    "Relay datagram to {addr} too large ({direction}); check negotiated MTU"
                );
            }
        }
        Err(err) => log::debug!("Relay datagram to {addr} dropped ({direction}): {err}"),
    }
}

async fn relay(
    addr: SocketAddr,
    stream: &mut impl StreamTrait,
    peer: &mut Box<dyn StreamTrait>,
    total_limiter: Limiter,
    id: String,
) -> ResultType<()> {
    let ip = addr.ip().to_string();
    // 双栈监听把 IPv4 客户端报成 ::ffff:a.b.c.d，列表里两种形式都可能存在。
    let unmapped = hbb_common::try_into_v4(addr).ip().to_string();
    let listed = |list: &HashSet<String>| list.contains(&ip) || list.contains(&unmapped);
    let mut tm = std::time::Instant::now();
    let mut elapsed = 0;
    let mut total = 0;
    let mut total_s = 0;
    let mut highest_s = 0;
    let mut downgrade: bool = false;
    let mut blacked: bool = false;
    let sb = SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64;
    let limiter = <Limiter>::new(sb);
    let blacklist_limiter = <Limiter>::new(LIMIT_SPEED.load(Ordering::SeqCst) as _);
    let downgrade_threshold =
        (sb * DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100. / 1000.) as usize; // in bit/ms
    let mut timer = interval(Duration::from_secs(3));
    let mut last_recv_time = std::time::Instant::now();
    // datagram 只在两端都支持时转发；单端支持说明另一端走了 legacy stream，
    // 此时丢弃并由发送侧重传，不能影响控制与业务流。
    let mut stream_dg = stream.datagram_handle();
    let mut peer_dg = peer.datagram_handle();
    if stream_dg.is_some() != peer_dg.is_some() {
        log::info!(
            "Relay datagram disabled for {}: inbound={} peer={}",
            addr,
            stream_dg.is_some(),
            peer_dg.is_some()
        );
    }
    // TooLarge 是系统性错误（MTU 协商不一致），每次会话只告警一次。
    let mut logged_too_large = false;
    loop {
        tokio::select! {
            res = peer.recv() => {
                if let Some(Ok(bytes)) = res {
                    last_recv_time = std::time::Instant::now();
                    let nb = bytes.len() * 8;
                    if blacked || downgrade {
                        blacklist_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total += nb;
                    total_s += nb;
                    if !bytes.is_empty() {
                        timeout(RELAY_WRITE_TIMEOUT_MS, stream.send_raw(bytes.into())).await??;
                    }
                } else {
                    break;
                }
            },
            res = stream.recv() => {
                if let Some(Ok(bytes)) = res {
                    last_recv_time = std::time::Instant::now();
                    let nb = bytes.len() * 8;
                    if blacked || downgrade {
                        blacklist_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total += nb;
                    total_s += nb;
                    if !bytes.is_empty() {
                        timeout(RELAY_WRITE_TIMEOUT_MS, peer.send_raw(bytes.into())).await??;
                    }
                } else {
                    break;
                }
            },
            // 用克隆构造 future：select! 会先求值 future 再判 guard，
            // 直接在 future 里 expect 会在 peer_dg 为 None 时 panic。
            res = async {
                match peer_dg.clone() {
                    Some(handle) => handle.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok(bytes) => {
                        last_recv_time = std::time::Instant::now();
                        let nb = bytes.len() * 8;
                        if blacked || downgrade {
                            blacklist_limiter.consume(nb).await;
                        } else {
                            limiter.consume(nb).await;
                        }
                        total_limiter.consume(nb).await;
                        total += nb;
                        total_s += nb;
                        forward_datagram(
                            addr,
                            "peer->inbound",
                            bytes,
                            stream_dg.as_ref(),
                            &mut logged_too_large,
                        );
                    }
                    // datagram 通道失效不影响 stream：只停止监听该方向。
                    Err(err) => {
                        log::debug!("Relay datagram from peer {addr} ended: {err}");
                        peer_dg = None;
                    }
                }
            },
            res = async {
                match stream_dg.clone() {
                    Some(handle) => handle.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok(bytes) => {
                        last_recv_time = std::time::Instant::now();
                        let nb = bytes.len() * 8;
                        if blacked || downgrade {
                            blacklist_limiter.consume(nb).await;
                        } else {
                            limiter.consume(nb).await;
                        }
                        total_limiter.consume(nb).await;
                        total += nb;
                        total_s += nb;
                        forward_datagram(
                            addr,
                            "inbound->peer",
                            bytes,
                            peer_dg.as_ref(),
                            &mut logged_too_large,
                        );
                    }
                    Err(err) => {
                        log::debug!("Relay datagram from inbound {addr} ended: {err}");
                        stream_dg = None;
                    }
                }
            },
            _ = timer.tick() => {
                if last_recv_time.elapsed().as_secs() > 30 {
                    bail!("Timeout");
                }
            }
        }

        let n = tm.elapsed().as_millis() as usize;
        if n >= 1_000 {
            if listed(&*BLOCKLIST.read().await) {
                log::info!("{} blocked", ip);
                break;
            }
            blacked = listed(&*BLACKLIST.read().await);
            tm = std::time::Instant::now();
            let speed = total_s / n;
            if speed > highest_s {
                highest_s = speed;
            }
            elapsed += n;
            USAGE.write().await.insert(
                id.clone(),
                (elapsed as _, total as _, highest_s as _, speed as _),
            );
            total_s = 0;
            if elapsed > DOWNGRADE_START_CHECK.load(Ordering::SeqCst)
                && !downgrade
                && total > elapsed * downgrade_threshold
            {
                downgrade = true;
                log::info!(
                    "Downgrade {}, exceed downgrade threshold {}bit/ms in {}ms",
                    id,
                    downgrade_threshold,
                    elapsed
                );
            }
        }
    }
    Ok(())
}

fn get_server_sk(key: &str) -> ResultType<String> {
    let mut key = key.to_owned();
    if let Ok(sk) = base64::decode(&key) {
        if sk.len() == sign::SECRETKEYBYTES {
            log::info!("The key is a crypto private key");
            key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
        }
    }

    if key == "-" || key == "_" {
        let (pk, _) = crate::common::gen_sk(300)?;
        key = pk;
    }

    if !key.is_empty() {
        log::info!("Key: {}", key);
    }

    Ok(key)
}

#[async_trait]
pub(crate) trait StreamTrait: Send + Sync + 'static {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>>;
    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()>;
    fn is_ws(&self) -> bool;
    fn set_raw(&mut self);
    fn close_auth_failed(&mut self) {}

    /// 帧模式下的单包上限；非帧传输忽略。
    fn set_max_packet_length(&mut self, _n: usize) {}

    /// 该传输的无序 datagram 出口（目前只有 QUIC）。
    ///
    /// 返回独立句柄而不是在 stream 上开方法：relay 需要同时轮询两个方向的 stream
    /// 与 datagram，共用 `&mut self` 会互相借用冲突。
    fn datagram_handle(&self) -> Option<crate::quic_relay::DatagramHandle> {
        None
    }
}

#[async_trait]
impl StreamTrait for FramedStream {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        self.next().await
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        self.send_bytes(bytes).await
    }

    fn is_ws(&self) -> bool {
        false
    }

    fn set_raw(&mut self) {
        self.set_raw();
    }

    fn set_max_packet_length(&mut self, n: usize) {
        self.0.codec_mut().set_max_packet_length(n);
    }
}

#[async_trait]
impl StreamTrait for tokio_tungstenite::WebSocketStream<TcpStream> {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        if let Some(msg) = self.next().await {
            match msg {
                Ok(msg) => {
                    match msg {
                        tungstenite::Message::Binary(bytes) => {
                            Some(Ok(bytes[..].into())) // to-do: poor performance
                        }
                        _ => Some(Ok(BytesMut::new())),
                    }
                }
                Err(err) => Some(Err(Error::new(std::io::ErrorKind::Other, err.to_string()))),
            }
        } else {
            None
        }
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        Ok(self
            .send(tungstenite::Message::Binary(bytes.to_vec()))
            .await?) // to-do: poor performance
    }

    fn is_ws(&self) -> bool {
        true
    }

    fn set_raw(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expire_waiter_keeps_reused_id() {
        struct DummyStream;

        #[async_trait]
        impl StreamTrait for DummyStream {
            async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
                None
            }

            async fn send_raw(&mut self, _bytes: Bytes) -> ResultType<()> {
                Ok(())
            }

            fn is_ws(&self) -> bool {
                false
            }

            fn set_raw(&mut self) {}
        }

        let mut peers: HashMap<String, WaitingPeer> = HashMap::new();
        let stale = Arc::new(());
        let fresh = Arc::new(());
        peers.insert("id".to_owned(), (stale.clone(), Box::new(DummyStream)));
        expire_waiter(&mut peers, "id", &fresh);
        assert_eq!(peers.len(), 1, "a stale waiter removed a reused id");
        peers.insert("id".to_owned(), (fresh.clone(), Box::new(DummyStream)));
        expire_waiter(&mut peers, "id", &stale);
        assert_eq!(peers.len(), 1, "a stale waiter removed a reused id");
        expire_waiter(&mut peers, "id", &fresh);
        assert!(peers.is_empty());
    }

    #[test]
    fn quic_extra_ports_parse_and_reject_conflicts() {
        assert_eq!(
            parse_quic_extra_ports("", 21117).unwrap(),
            Vec::<u16>::new()
        );
        assert_eq!(
            parse_quic_extra_ports(" 5443 , 6443 ", 21117).unwrap(),
            vec![5443, 6443]
        );
        assert!(parse_quic_extra_ports("21117", 21117).is_err());
        assert!(parse_quic_extra_ports("5443,5443", 21117).is_err());
        assert!(parse_quic_extra_ports("0", 21117).is_err());
        assert!(parse_quic_extra_ports("70000", 21117).is_err());
        assert!(parse_quic_extra_ports("udp/5443", 21117).is_err());
    }

    async fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
        let len = payload.len();
        let head_len = if len <= 0x3f {
            1
        } else if len <= 0x3fff {
            2
        } else if len <= 0x3f_ffff {
            3
        } else {
            4
        };
        let encoded = ((len as u32) << 2) | (head_len as u32 - 1);
        stream.write_all(&encoded.to_le_bytes()[..head_len]).await?;
        stream.write_all(payload).await
    }

    async fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let mut head = [0u8; 4];
        stream.read_exact(&mut head[..1]).await?;
        let head_len = ((head[0] & 0x03) + 1) as usize;
        if head_len > 1 {
            stream.read_exact(&mut head[1..head_len]).await?;
        }
        let len = (u32::from_le_bytes(head) >> 2) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        Ok(payload)
    }

    fn test_options(services: HashMap<String, ServiceTarget>) -> Arc<RelayOptions> {
        Arc::new(RelayOptions {
            key: String::new(),
            token_secret: "secret".to_owned(),
            upstream: UpstreamConfig {
                quic_addr: String::new(),
                tcp_addr: String::new(),
                pin: None,
                sni: String::new(),
                ipv6: IpPreference::Off,
            },
            services,
            service_timeout: Duration::from_millis(2_000),
        })
    }

    async fn spawn_relay(
        options: Arc<RelayOptions>,
    ) -> ResultType<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            make_pair_(
                FramedStream::from(stream, peer),
                peer,
                &options,
                <Limiter>::new(1e9),
                Transport::Tcp,
            )
            .await;
        });
        Ok((addr, handle))
    }

    fn request(service_id: &str, secret: &str) -> ServiceRequest {
        let request_id = [7u8; 16];
        ServiceRequest {
            version: service::VERSION,
            service_id: service_id.to_owned(),
            request_id,
            proof: service::proof(secret, service::VERSION, service_id, &request_id),
            client_info: None,
        }
    }

    async fn read_result(stream: &mut TcpStream) -> ResultType<ServiceCode> {
        let payload = read_frame(stream).await?;
        let result = service::ServiceResult::parse(&payload)
            .ok_or_else(|| anyhow::anyhow!("invalid service result"))?;
        Ok(result.code)
    }

    #[tokio::test]
    async fn service_frame_reaches_local_target_and_keeps_bytes_transparent() -> ResultType<()> {
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let target_addr = target.local_addr()?;
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 4];
            socket.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            socket.write_all(b"pong").await.unwrap();
            socket.shutdown().await.ok();
        });

        let mut services = HashMap::new();
        services.insert(
            "test.svc".to_owned(),
            ServiceTarget::Tcp(target_addr.to_string()),
        );
        let (relay_addr, relay_task) = spawn_relay(test_options(services)).await?;

        let mut agent = TcpStream::connect(relay_addr).await?;
        write_frame(&mut agent, &request("test.svc", "secret").encode()).await?;
        assert_eq!(read_result(&mut agent).await?, ServiceCode::Ok);

        // OK 之后进入 raw 转发：内层字节原样通过，不再套一层长度帧。
        agent.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        agent.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"pong");

        target_task.await?;
        relay_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn invalid_proof_is_denied() -> ResultType<()> {
        let (relay_addr, relay_task) = spawn_relay(test_options(HashMap::new())).await?;
        let mut agent = TcpStream::connect(relay_addr).await?;
        write_frame(&mut agent, &request("test.svc", "wrong").encode()).await?;
        assert_eq!(read_result(&mut agent).await?, ServiceCode::Denied);
        relay_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn unknown_service_is_not_found() -> ResultType<()> {
        let (relay_addr, relay_task) = spawn_relay(test_options(HashMap::new())).await?;
        let mut agent = TcpStream::connect(relay_addr).await?;
        write_frame(&mut agent, &request("test.svc", "secret").encode()).await?;
        assert_eq!(read_result(&mut agent).await?, ServiceCode::NotFound);
        relay_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn unavailable_local_target_is_reported() -> ResultType<()> {
        // 绑定后立即释放端口，确保连接被拒绝。
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            listener.local_addr()?.port()
        };
        let mut services = HashMap::new();
        services.insert(
            "test.svc".to_owned(),
            ServiceTarget::Tcp(format!("127.0.0.1:{port}")),
        );
        let (relay_addr, relay_task) = spawn_relay(test_options(services)).await?;
        let mut agent = TcpStream::connect(relay_addr).await?;
        write_frame(&mut agent, &request("test.svc", "secret").encode()).await?;
        assert_eq!(read_result(&mut agent).await?, ServiceCode::Unavailable);
        relay_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn newer_service_version_is_rejected() -> ResultType<()> {
        let (relay_addr, relay_task) = spawn_relay(test_options(HashMap::new())).await?;
        let mut agent = TcpStream::connect(relay_addr).await?;
        let request_id = [1u8; 16];
        let mut request = request("test.svc", "secret");
        request.version = service::VERSION + 1;
        request.proof = service::proof("secret", request.version, &request.service_id, &request_id);
        write_frame(&mut agent, &request.encode()).await?;
        assert_eq!(
            read_result(&mut agent).await?,
            ServiceCode::UnsupportedVersion
        );
        relay_task.abort();
        Ok(())
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    async fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
        let len = payload.len();
        let encoded = ((len as u32) << 2) | 0;
        stream.write_all(&encoded.to_le_bytes()[..1]).await?;
        stream.write_all(payload).await
    }

    async fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let mut head = [0u8; 4];
        stream.read_exact(&mut head[..1]).await?;
        let head_len = ((head[0] & 0x03) + 1) as usize;
        if head_len > 1 {
            stream.read_exact(&mut head[1..head_len]).await?;
        }
        let len = (u32::from_le_bytes(head) >> 2) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        Ok(payload)
    }

    /// edge 不解析服务映射，只把服务首包与后续字节转发到 upstream。
    #[tokio::test]
    async fn edge_forwards_service_stream_to_upstream() -> ResultType<()> {
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        let upstream_task = tokio::spawn(async move {
            let (mut stream, addr) = upstream.accept().await.unwrap();
            let payload = read_frame(&mut stream).await.unwrap();
            let request = service::ServiceRequest::parse(&payload).unwrap();
            assert_eq!(request.service_id, "test.svc");
            let result = service::ServiceResult {
                version: request.version,
                request_id: request.request_id,
                code: ServiceCode::Ok,
            };
            write_frame(&mut stream, &result.encode()).await.unwrap();
            // raw 回显
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").await.unwrap();
            stream.shutdown().await.ok();
            addr
        });

        let edge = TcpListener::bind("127.0.0.1:0").await?;
        let edge_addr = edge.local_addr()?;
        let options = Arc::new(RelayOptions {
            key: String::new(),
            token_secret: "secret".to_owned(),
            upstream: UpstreamConfig {
                quic_addr: String::new(),
                tcp_addr: upstream_addr.to_string(),
                pin: None,
                sni: String::new(),
                ipv6: IpPreference::Off,
            },
            services: HashMap::new(),
            service_timeout: Duration::from_millis(2_000),
        });
        let edge_options = options.clone();
        let edge_task = tokio::spawn(async move {
            let (stream, addr) = edge.accept().await.unwrap();
            make_pair_(
                FramedStream::from(stream, addr),
                addr,
                &edge_options,
                <Limiter>::new(1e9),
                Transport::Tcp,
            )
            .await;
        });

        let mut agent = TcpStream::connect(edge_addr).await?;
        let request_id = [5u8; 16];
        let request = service::ServiceRequest {
            version: service::VERSION,
            service_id: "test.svc".to_owned(),
            request_id,
            proof: service::proof("secret", service::VERSION, "test.svc", &request_id),
            client_info: None,
        };
        write_frame(&mut agent, &request.encode()).await?;
        let payload = read_frame(&mut agent).await?;
        let result = service::ServiceResult::parse(&payload)
            .ok_or_else(|| anyhow::anyhow!("invalid result"))?;
        assert_eq!(result.code, ServiceCode::Ok);

        agent.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        agent.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"pong");

        upstream_task.await?;
        edge_task.abort();
        Ok(())
    }
}

#[cfg(test)]
mod leaf_service_tests {
    use super::*;

    async fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
        let len = payload.len();
        let head_len = if len <= 0x3f {
            1
        } else if len <= 0x3fff {
            2
        } else {
            3
        };
        let encoded = ((len as u32) << 2) | (head_len as u32 - 1);
        stream.write_all(&encoded.to_le_bytes()[..head_len]).await?;
        stream.write_all(payload).await
    }

    async fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let mut head = [0u8; 4];
        stream.read_exact(&mut head[..1]).await?;
        let head_len = ((head[0] & 0x03) + 1) as usize;
        if head_len > 1 {
            stream.read_exact(&mut head[1..head_len]).await?;
        }
        let len = (u32::from_le_bytes(head) >> 2) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        Ok(payload)
    }

    fn request(service_id: &str) -> service::ServiceRequest {
        let request_id = [9u8; 16];
        service::ServiceRequest {
            version: service::VERSION,
            service_id: service_id.to_owned(),
            request_id,
            proof: service::proof("secret", service::VERSION, service_id, &request_id),
            client_info: None,
        }
    }

    /// 叶子同时配了 upstream 和本地服务时，声明的 service ID 走本地，其余才转发。
    #[tokio::test]
    async fn leaf_serves_declared_service_locally_and_forwards_the_rest() -> ResultType<()> {
        let local = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = local.local_addr()?;
        let local_task = tokio::spawn(async move {
            let (mut socket, _) = local.accept().await.unwrap();
            let mut buf = [0u8; 4];
            socket.read_exact(&mut buf).await.unwrap();
            socket.write_all(&buf).await.unwrap();
            socket.shutdown().await.ok();
        });

        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;

        let mut services = HashMap::new();
        services.insert(
            "rustnet.observer".to_owned(),
            ServiceTarget::Tcp(local_addr.to_string()),
        );
        let options = Arc::new(RelayOptions {
            key: String::new(),
            token_secret: "secret".to_owned(),
            upstream: UpstreamConfig {
                quic_addr: String::new(),
                tcp_addr: upstream_addr.to_string(),
                pin: None,
                sni: String::new(),
                ipv6: IpPreference::Off,
            },
            services,
            service_timeout: Duration::from_millis(2_000),
        });

        let leaf = TcpListener::bind("127.0.0.1:0").await?;
        let leaf_addr = leaf.local_addr()?;
        let leaf_options = options.clone();
        let leaf_task = tokio::spawn(async move {
            let (stream, addr) = leaf.accept().await.unwrap();
            make_pair_(
                FramedStream::from(stream, addr),
                addr,
                &leaf_options,
                <Limiter>::new(1e9),
                Transport::Tcp,
            )
            .await;
        });

        let mut agent = TcpStream::connect(leaf_addr).await?;
        write_frame(&mut agent, &request("rustnet.observer").encode()).await?;
        let payload = read_frame(&mut agent).await?;
        let result = service::ServiceResult::parse(&payload)
            .ok_or_else(|| anyhow::anyhow!("invalid result"))?;
        assert_eq!(result.code, ServiceCode::Ok);

        agent.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        agent.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");

        // 本地服务命中时不应该碰 upstream
        assert!(
            tokio::time::timeout(Duration::from_millis(300), upstream.accept())
                .await
                .is_err(),
            "declared service must not be forwarded upstream"
        );

        local_task.await?;
        leaf_task.abort();
        Ok(())
    }
}
