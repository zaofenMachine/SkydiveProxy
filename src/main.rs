mod injector;
mod packet;
mod sni;
mod socks5;
mod sysproxy;
mod tcp_stack;
mod tracker;
mod udp_proxy;
mod windivert;

use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use packet::{is_bypass_ip, parse_packet, TcpTuple, IPPROTO_TCP, IPPROTO_UDP};
use parking_lot::RwLock;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tcp_stack::{run_tcp_engine, InterceptedTcpPacket};
use tokio::sync::{mpsc, Notify};
use tracker::ProcessTracker;
use tracing::{debug, error, info, warn};
use udp_proxy::{run_udp_engine, InterceptedUdpPacket};
use windivert::{
    validate_filter, WinDivertHandle, WINDIVERT_EVENT_SOCKET_ACCEPT, WINDIVERT_EVENT_SOCKET_BIND,
    WINDIVERT_EVENT_SOCKET_CLOSE, WINDIVERT_EVENT_SOCKET_CONNECT, WINDIVERT_EVENT_SOCKET_LISTEN,
    WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SEND_ONLY, WINDIVERT_FLAG_SNIFF,
    WINDIVERT_LAYER_NETWORK, WINDIVERT_LAYER_SOCKET, WINDIVERT_PARAM_QUEUE_LENGTH,
    WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
};

const NETWORK_FILTER: &str = concat!(
    "outbound and !loopback and (tcp or udp) and ",
    "(ipv6 or (",
    "ip.DstAddr < 224.0.0.0 and ",
    "(ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and ",
    "(ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and ",
    "(ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) and ",
    "(ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and ",
    "(ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)))"
);

const SOCKET_FILTER: &str = "tcp or udp";

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ProxyMode {
    /// Driverless WS2_32 IAT hook mode (recommended; 100% compatible with LeiGod/NNDivert)
    Hook,
    /// WinDivert kernel packet interception mode (conflicts with NNDivert/other WinDivert drivers)
    Windivert,
}

#[derive(Parser, Debug)]
#[command(
    name = "skydive-proxy",
    version,
    about = "Per-process transparent TCP + UDP proxy for Codex Skydive without TUN"
)]
struct Args {
    /// Proxy engine mode: `hook` (driverless, default) or `windivert`
    #[arg(long, value_enum, default_value_t = ProxyMode::Hook)]
    mode: ProxyMode,

    /// Comma-separated target process names (case-insensitive)
    #[arg(long, default_value = "Skydive.exe")]
    targets: String,

    /// Override upstream SOCKS5 proxy address (e.g. 127.0.0.1:7897).
    /// By default reads Windows System Proxy (ProxyServer) automatically.
    #[arg(long)]
    proxy: Option<String>,

    /// [windivert mode] Keep WinDivert network capture open even when no target process is running
    #[arg(long)]
    always_capture: bool,

    /// Run read-only environment & proxy self-check (no Administrator required) and exit
    #[arg(long)]
    check: bool,

    /// Also tee logs to this file path (overwritten on each launch)
    #[arg(long)]
    log_file: Option<PathBuf>,

    /// Enable verbose debug logging
    #[arg(short, long)]
    verbose: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let level = if args.verbose { "debug" } else { "info" };
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));

    if let Some(log_path) = &args.log_file {
        use tracing_subscriber::fmt::writer::MakeWriterExt;
        let file = std::fs::File::create(log_path)
            .with_context(|| format!("Failed to create log file {}", log_path.display()))?;
        let file_writer = std::sync::Mutex::new(file);
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_target(false)
            .with_ansi(false)
            .with_writer(std::io::stdout.and(file_writer))
            .compact()
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_target(false)
            .compact()
            .init();
    }

    let target_list: Vec<String> = args
        .targets
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if target_list.is_empty() {
        bail!("--targets cannot be empty");
    }

    let manual_proxy: Option<SocketAddr> = match &args.proxy {
        Some(raw) => Some(
            sysproxy::parse_proxy_server(raw)
                .with_context(|| format!("Invalid --proxy value {:?}", raw))?,
        ),
        None => None,
    };

    if args.check {
        return run_self_check(&target_list, manual_proxy).await;
    }

    info!(
        "=== skydive-proxy v{} (mode: {:?}) ===",
        env!("CARGO_PKG_VERSION"),
        args.mode
    );
    info!("目标进程: {}", target_list.join(", "));

    if !sysproxy::is_elevated() {
        error!("当前不是管理员权限，无法接管 uiAccess 进程 (Skydive.exe)。");
        error!("请直接双击 run-admin.cmd，或右键以「管理员身份运行」。");
        bail!("Administrator privileges required");
    }

    match args.mode {
        ProxyMode::Hook => run_hook_mode(&target_list, manual_proxy).await,
        ProxyMode::Windivert => {
            run_windivert_mode(&target_list, manual_proxy, args.always_capture).await
        }
    }
}

async fn run_hook_mode(target_list: &[String], manual_proxy: Option<SocketAddr>) -> Result<()> {
    let dll_path = injector::find_hook_dll()?;
    info!("无驱动模式：使用 {}（不加载任何内核驱动，与雷神加速器完全兼容）", dll_path.display());

    // Manage optional override file next to DLL
    let override_file = dll_path
        .parent()
        .map(|p| p.join("skydive-proxy.override.txt"));
    if let Some(ref ov) = override_file {
        if let Some(addr) = manual_proxy {
            std::fs::write(ov, addr.to_string())
                .with_context(|| format!("Failed to write {}", ov.display()))?;
        } else if ov.exists() {
            let _ = std::fs::remove_file(ov);
        }
    }

    let initial_proxy = resolve_active_proxy(manual_proxy);
    match initial_proxy {
        Some(addr) => {
            info!("上游代理 (SOCKS5 TCP+UDP): {}", addr);
            match socks5::probe_proxy(addr).await {
                Ok(relay) => info!(
                    "代理探测成功: SOCKS5 TCP & UDP ASSOCIATE 可用 (relay={})",
                    relay
                ),
                Err(e) => warn!(
                    "代理探测失败 ({}): {} — 请确认 Clash Verge 已运行，工具将继续等待并自动生效",
                    addr, e
                ),
            }
        }
        None => {
            warn!("当前未检测到已开启的 Windows 系统代理，开启后 skydive_hook.dll 会自动识别");
        }
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let pipe_thread = injector::start_log_pipe_server(shutdown.clone())?;

    let tracker = ProcessTracker::new(target_list);
    let mut injected_pids: HashSet<u32> = HashSet::new();
    let mut first_seen_pids: HashMap<u32, Instant> = HashMap::new();
    let mut failed_pids: HashMap<u32, Instant> = HashMap::new();

    info!("等待目标进程启动（只作用于目标进程，对其他所有程序 0 影响，按 Ctrl+C 退出）...");

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut poll = tokio::time::interval(Duration::from_millis(50));

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                info!("收到退出信号，正在停止守护进程...");
                break;
            }
            _ = poll.tick() => {
                let running = tracker.scan_running_targets();
                let current_pids: HashSet<u32> = running.iter().map(|(pid, _)| *pid).collect();

                // Clean exited PIDs
                injected_pids.retain(|pid| {
                    if !current_pids.contains(pid) {
                        info!("目标进程已退出 (PID={})", pid);
                        false
                    } else {
                        true
                    }
                });
                first_seen_pids.retain(|pid, _| current_pids.contains(pid));
                failed_pids.retain(|pid, _| current_pids.contains(pid));

                for (pid, name) in running {
                    if injected_pids.contains(&pid) {
                        continue;
                    }
                    // Wait 250ms so short-lived MSIX bootstrapper processes exit naturally and
                    // Skydive finishes connecting its SKYDIVE_SETTINGS_SOCKET named pipe first.
                    let seen_at = *first_seen_pids.entry(pid).or_insert_with(Instant::now);
                    if seen_at.elapsed() < Duration::from_millis(250) {
                        continue;
                    }
                    if let Some(last_fail) = failed_pids.get(&pid) {
                        if last_fail.elapsed() < Duration::from_secs(3) {
                            continue;
                        }
                    }

                    if injector::is_module_loaded(pid, "skydive_hook.dll") {
                        info!("检测到 {} (PID={}) 已加载 skydive_hook.dll，跳过重复注入", name, pid);
                        injected_pids.insert(pid);
                        continue;
                    }

                    info!("检测到目标进程 {} (PID={})，正在注入 skydive_hook.dll...", name, pid);
                    match injector::inject_dll(pid, &dll_path) {
                        Ok(()) => {
                            info!("注入成功: {} (PID={})", name, pid);
                            injected_pids.insert(pid);
                            failed_pids.remove(&pid);
                        }
                        Err(e) => {
                            error!("注入 {} (PID={}) 失败: {}", name, pid, e);
                            failed_pids.insert(pid, Instant::now());
                        }
                    }
                }
            }
        }
    }

    shutdown.store(true, Ordering::SeqCst);
    injector::wake_log_pipe_for_shutdown();
    let _ = pipe_thread.join();
    if let Some(ref ov) = override_file {
        if manual_proxy.is_some() {
            let _ = std::fs::remove_file(ov);
        }
    }
    info!("skydive-proxy 已安全退出。");
    Ok(())
}

use std::collections::HashMap;

async fn run_windivert_mode(
    target_list: &[String],
    manual_proxy: Option<SocketAddr>,
    always_capture: bool,
) -> Result<()> {
    validate_filter(SOCKET_FILTER, WINDIVERT_LAYER_SOCKET)?;
    validate_filter(NETWORK_FILTER, WINDIVERT_LAYER_NETWORK)?;

    let initial_proxy = resolve_active_proxy(manual_proxy);
    match initial_proxy {
        Some(addr) => {
            info!("上游代理 (SOCKS5 TCP+UDP): {}", addr);
            match socks5::probe_proxy(addr).await {
                Ok(relay) => info!(
                    "代理探测成功: SOCKS5 TCP & UDP ASSOCIATE 可用 (relay={})",
                    relay
                ),
                Err(e) => warn!(
                    "代理探测失败 ({}): {} — 请确认 Clash Verge 已运行且 mixed-port 开启",
                    addr, e
                ),
            }
        }
        None => {
            warn!("当前未检测到已开启的 Windows 系统代理，工具会每 5 秒自动检测");
        }
    }

    let proxy_addr = Arc::new(RwLock::new(initial_proxy));
    let tracker = Arc::new(ProcessTracker::new(target_list));
    tracker.seed_all_tables();

    let active_tcp_tuples: Arc<RwLock<HashSet<TcpTuple>>> = Arc::new(RwLock::new(HashSet::new()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let target_wake = Arc::new(Notify::new());

    let injector = Arc::new(
        WinDivertHandle::open("false", WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SEND_ONLY)
            .context("打开 WinDivert SEND_ONLY 句柄失败（若提示 GUID 已存在，通常是雷神加速器 NNDivert 冲突，请改用默认 --mode hook）")?,
    );

    let socket_handle = Arc::new(
        WinDivertHandle::open(
            SOCKET_FILTER,
            WINDIVERT_LAYER_SOCKET,
            0,
            WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
        )
        .context("打开 WinDivert SOCKET 监听句柄失败")?,
    );
    let _ = socket_handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 16384);

    let (tcp_tx, tcp_rx) = mpsc::unbounded_channel::<InterceptedTcpPacket>();
    let (udp_tx, udp_rx) = mpsc::unbounded_channel::<InterceptedUdpPacket>();

    let tcp_task = tokio::spawn(run_tcp_engine(
        tcp_rx,
        active_tcp_tuples.clone(),
        injector.clone(),
        proxy_addr.clone(),
    ));
    let udp_task = tokio::spawn(run_udp_engine(
        udp_rx,
        injector.clone(),
        proxy_addr.clone(),
    ));

    let proxy_refresh_task = if manual_proxy.is_none() {
        let proxy_addr_clone = proxy_addr.clone();
        let shutdown_clone = shutdown.clone();
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.tick().await;
            while !shutdown_clone.load(Ordering::Relaxed) {
                interval.tick().await;
                let latest = resolve_active_proxy(None);
                let mut guard = proxy_addr_clone.write();
                if *guard != latest {
                    match latest {
                        Some(a) => info!("系统代理已更新为: {}", a),
                        None => warn!("检测到 Windows 系统代理已关闭"),
                    }
                    *guard = latest;
                }
            }
        }))
    } else {
        None
    };

    let socket_thread = {
        let handle = socket_handle.clone();
        let tracker = tracker.clone();
        let shutdown = shutdown.clone();
        let wake = target_wake.clone();
        std::thread::Builder::new()
            .name("wd-socket".to_string())
            .spawn(move || {
                while !shutdown.load(Ordering::Relaxed) {
                    match handle.recv_event() {
                        Ok(addr) => {
                            let ev = addr.event();
                            let sock = addr.socket();
                            match ev {
                                WINDIVERT_EVENT_SOCKET_BIND
                                | WINDIVERT_EVENT_SOCKET_CONNECT
                                | WINDIVERT_EVENT_SOCKET_LISTEN
                                | WINDIVERT_EVENT_SOCKET_ACCEPT => {
                                    if tracker.on_socket_open(
                                        sock.protocol,
                                        sock.local_port,
                                        sock.process_id,
                                    ) {
                                        wake.notify_one();
                                    }
                                }
                                WINDIVERT_EVENT_SOCKET_CLOSE => {
                                    tracker.on_socket_close(
                                        sock.protocol,
                                        sock.local_port,
                                        sock.process_id,
                                    );
                                }
                                _ => {}
                            }
                        }
                        Err(e) => {
                            if shutdown.load(Ordering::Relaxed) {
                                break;
                            }
                            debug!("SOCKET recv_event error: {}", e);
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            })?
    };

    let active_net_handle: Arc<RwLock<Option<Arc<WinDivertHandle>>>> = Arc::new(RwLock::new(None));
    let mut net_worker: Option<std::thread::JoinHandle<()>> = None;
    let mut last_target_seen: Option<Instant> = None;
    let mut last_logged_pids: Vec<u32> = Vec::new();

    if always_capture {
        info!("--always-capture 已开启：立即启用网络包拦截");
        start_network_capture(
            &active_net_handle,
            &mut net_worker,
            &tracker,
            &active_tcp_tuples,
            &tcp_tx,
            &udp_tx,
            &shutdown,
        )?;
    } else {
        info!("等待目标进程启动（空闲时不拦截系统任何数据包，按 Ctrl+C 退出）...");
    }

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut poll_interval = tokio::time::interval(Duration::from_millis(150));

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                info!("收到退出信号，正在清理 WinDivert 句柄...");
                break;
            }
            _ = target_wake.notified() => {
                if !always_capture && active_net_handle.read().is_none() {
                    let running = tracker.scan_running_targets();
                    if !running.is_empty() {
                        let pids: Vec<u32> = running.iter().map(|(p, _)| *p).collect();
                        info!("检测到目标进程启动 {:?}，立即开启透明代理拦截", running);
                        last_logged_pids = pids;
                        last_target_seen = Some(Instant::now());
                        tracker.seed_all_tables();
                        if let Err(e) = start_network_capture(
                            &active_net_handle,
                            &mut net_worker,
                            &tracker,
                            &active_tcp_tuples,
                            &tcp_tx,
                            &udp_tx,
                            &shutdown,
                        ) {
                            error!("开启网络拦截失败: {}", e);
                        }
                    }
                }
            }
            _ = poll_interval.tick() => {
                let running = tracker.scan_running_targets();
                let pids: Vec<u32> = running.iter().map(|(p, _)| *p).collect();
                if !running.is_empty() {
                    last_target_seen = Some(Instant::now());
                    if pids != last_logged_pids {
                        info!("检测到目标进程运行中: {:?}", running);
                        last_logged_pids = pids;
                        tracker.seed_all_tables();
                    }
                    if !always_capture && active_net_handle.read().is_none() {
                        if let Err(e) = start_network_capture(
                            &active_net_handle,
                            &mut net_worker,
                            &tracker,
                            &active_tcp_tuples,
                            &tcp_tx,
                            &udp_tx,
                            &shutdown,
                        ) {
                            error!("开启网络拦截失败: {}", e);
                        }
                    }
                } else {
                    if !last_logged_pids.is_empty() {
                        info!("目标进程已全部退出");
                        last_logged_pids.clear();
                    }
                    if !always_capture {
                        if let Some(seen) = last_target_seen {
                            if seen.elapsed() >= Duration::from_secs(5)
                                && active_net_handle.read().is_some()
                            {
                                info!("目标进程已退出超过 5 秒，暂停网络拦截（恢复空闲零开销）");
                                stop_network_capture(&active_net_handle, &mut net_worker);
                            }
                        }
                    }
                }
            }
        }
    }

    shutdown.store(true, Ordering::SeqCst);
    stop_network_capture(&active_net_handle, &mut net_worker);
    socket_handle.shutdown(windivert::WINDIVERT_SHUTDOWN_BOTH);
    let _ = socket_thread.join();

    drop(tcp_tx);
    drop(udp_tx);
    if let Some(t) = proxy_refresh_task {
        t.abort();
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), tcp_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), udp_task).await;
    info!("skydive-proxy 已安全退出。");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn start_network_capture(
    active_net_handle: &Arc<RwLock<Option<Arc<WinDivertHandle>>>>,
    net_worker: &mut Option<std::thread::JoinHandle<()>>,
    tracker: &Arc<ProcessTracker>,
    active_tcp_tuples: &Arc<RwLock<HashSet<TcpTuple>>>,
    tcp_tx: &mpsc::UnboundedSender<InterceptedTcpPacket>,
    udp_tx: &mpsc::UnboundedSender<InterceptedUdpPacket>,
    shutdown: &Arc<AtomicBool>,
) -> Result<()> {
    if active_net_handle.read().is_some() {
        return Ok(());
    }

    let handle = Arc::new(
        WinDivertHandle::open(NETWORK_FILTER, WINDIVERT_LAYER_NETWORK, 0, 0)
            .context("打开 WinDivert NETWORK 拦截句柄失败")?,
    );
    let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
    let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, 33_554_432);
    let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_TIME, 4000);

    *active_net_handle.write() = Some(handle.clone());

    let tracker = tracker.clone();
    let active_tcp_tuples = active_tcp_tuples.clone();
    let tcp_tx = tcp_tx.clone();
    let udp_tx = udp_tx.clone();
    let shutdown = shutdown.clone();
    let active_net_ref = active_net_handle.clone();

    let worker = std::thread::Builder::new()
        .name("wd-network".to_string())
        .spawn(move || {
            let mut buf = vec![0u8; 65535 + 64];
            loop {
                if shutdown.load(Ordering::Relaxed) || active_net_ref.read().is_none() {
                    break;
                }
                let (len, addr) = match handle.recv(&mut buf) {
                    Ok(v) => v,
                    Err(e) => {
                        if shutdown.load(Ordering::Relaxed) || active_net_ref.read().is_none() {
                            break;
                        }
                        debug!("NETWORK recv error: {}", e);
                        continue;
                    }
                };

                let raw = &buf[..len];
                let mut intercepted = false;

                if let Some(parsed) = parse_packet(raw) {
                    if !is_bypass_ip(parsed.dst_ip) {
                        match parsed.protocol {
                            IPPROTO_TCP => {
                                let tuple = TcpTuple {
                                    local_ip: parsed.src_ip,
                                    local_port: parsed.src_port,
                                    remote_ip: parsed.dst_ip,
                                    remote_port: parsed.dst_port,
                                };
                                let is_existing = active_tcp_tuples.read().contains(&tuple);
                                if is_existing
                                    || (parsed.is_tcp_syn_only()
                                        && tracker.is_target_port(IPPROTO_TCP, parsed.src_port))
                                {
                                    if !is_existing {
                                        active_tcp_tuples.write().insert(tuple);
                                    }
                                    let net = addr.network();
                                    let _ = tcp_tx.send(InterceptedTcpPacket {
                                        tuple,
                                        if_idx: net.if_idx,
                                        sub_if_idx: net.sub_if_idx,
                                        is_syn_only: parsed.is_tcp_syn_only(),
                                        raw_bytes: raw.to_vec(),
                                    });
                                    intercepted = true;
                                }
                            }
                            IPPROTO_UDP => {
                                if tracker.is_target_port(IPPROTO_UDP, parsed.src_port) {
                                    let net = addr.network();
                                    let _ = udp_tx.send(InterceptedUdpPacket {
                                        local_ip: parsed.src_ip,
                                        local_port: parsed.src_port,
                                        remote_ip: parsed.dst_ip,
                                        remote_port: parsed.dst_port,
                                        if_idx: net.if_idx,
                                        sub_if_idx: net.sub_if_idx,
                                        payload: parsed.payload.to_vec(),
                                    });
                                    intercepted = true;
                                }
                            }
                            _ => {}
                        }
                    }
                }

                if !intercepted {
                    if let Err(e) = handle.send(raw, &addr) {
                        debug!("Passthru WinDivertSend failed: {}", e);
                    }
                }
            }
        })?;

    *net_worker = Some(worker);
    Ok(())
}

fn stop_network_capture(
    active_net_handle: &Arc<RwLock<Option<Arc<WinDivertHandle>>>>,
    net_worker: &mut Option<std::thread::JoinHandle<()>>,
) {
    let old = active_net_handle.write().take();
    if let Some(h) = old {
        h.shutdown(windivert::WINDIVERT_SHUTDOWN_BOTH);
    }
    if let Some(worker) = net_worker.take() {
        let _ = worker.join();
    }
}

fn resolve_active_proxy(manual: Option<SocketAddr>) -> Option<SocketAddr> {
    if manual.is_some() {
        return manual;
    }
    sysproxy::read_windows_system_proxy()
        .ok()
        .and_then(|info| info.resolved)
}

async fn run_self_check(targets: &[String], manual_proxy: Option<SocketAddr>) -> Result<()> {
    println!("=== skydive-proxy 环境自检 ===");
    println!(
        "1. 管理员权限: {}",
        if sysproxy::is_elevated() {
            "是 (Elevated)"
        } else {
            "否 (运行时需以管理员身份启动)"
        }
    );

    let sys = sysproxy::read_windows_system_proxy();
    match &sys {
        Ok(info) => println!(
            "2. Windows 系统代理: enabled={}, ProxyServer={:?}, parsed={:?}",
            info.enabled, info.raw_server, info.resolved
        ),
        Err(e) => println!("2. Windows 系统代理读取失败: {}", e),
    }

    let proxy = manual_proxy.or_else(|| sys.ok().and_then(|i| i.resolved));
    match proxy {
        Some(addr) => match socks5::probe_proxy(addr).await {
            Ok(relay) => println!(
                "3. SOCKS5 代理探测 ({}): 成功! TCP & UDP ASSOCIATE 可用 (relay={})",
                addr, relay
            ),
            Err(e) => println!("3. SOCKS5 代理探测 ({}): 失败 - {}", addr, e),
        },
        None => println!("3. SOCKS5 代理探测: 跳过 (未配置代理)"),
    }

    match injector::find_hook_dll() {
        Ok(p) => println!("4. 无驱动 Hook DLL: 就绪 ({})", p.display()),
        Err(e) => println!("4. 无驱动 Hook DLL: 缺失 ({})", e),
    }

    let tracker = ProcessTracker::new(targets);
    let running = tracker.scan_running_targets();
    println!("5. 当前匹配的目标进程 ({:?}): {:?}", targets, running);
    Ok(())
}
