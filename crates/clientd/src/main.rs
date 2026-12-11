//! `dtfs-clientd`: Node-local Direct-BOS Data Plane Engine daemon for DTFS v0.2/v0.3.
//!
//! Thin binary wrapper over `dtfs_clientd`: accepts DTF1 loopback data traffic
//! (`127.0.0.1:7945`), runs the shared `DataEngine`, background flusher, and
//! HTTP observability server (`/healthz`, `/metrics`, `/debug/*`).

use dtfs_clientd::{
    bos_pool::BosPool,
    cache::CacheManager,
    config::Config,
    dtf1,
    install_glibc_arena_tuning,
    meta_client::MetaClient,
    metrics::Metrics,
    rss_governor::{resolve_max_rss_bytes, RssGovernor, DEFAULT_CLIENTD_MAX_RSS_BYTES},
    serve_http,
    spawn_background_flusher,
    write_buf::{DataEngine, DataEngineRssHooks},
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

fn main() {
    // Apply glibc arena governance BEFORE Tokio spawns worker threads.
    install_glibc_arena_tuning();

    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if let Ok(raw) = std::env::var("TOKIO_WORKER_THREADS") {
        if let Ok(n) = raw.trim().parse::<usize>() {
            if (1..=64).contains(&n) {
                builder.worker_threads(n);
            }
        }
    }
    let rt = builder
        .enable_all()
        .build()
        .expect("build tokio multi-thread runtime");

    if let Err(err) = rt.block_on(run()) {
        eprintln!("dtfs-clientd fatal error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> dtfs_proto_types::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cfg = if args.len() >= 2 {
        if matches!(args[1].as_str(), "-h" | "--help") {
            println!("Usage: dtfs-clientd [config.json]");
            return Ok(());
        }
        if matches!(args[1].as_str(), "-V" | "--version") {
            println!("dtfs-clientd {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Config::load_from_path(Path::new(&args[1]))?
    } else {
        let mut c = Config::default();
        c.normalize()?;
        c
    };
    let cfg = Arc::new(cfg);
    let token = Arc::new(cfg.resolve_token()?);
    let metrics = Arc::new(Metrics::default());

    let cache = CacheManager::open_with_caps(
        Path::new(&cfg.cache_dir),
        cfg.ram_read_bytes,
        cfg.disk_cache_bytes,
        cfg.disk_cache_max_files,
        cfg.durable_lru_max_digests,
        Arc::clone(&metrics),
    )?;
    let meta = Arc::new(MetaClient::new(
        cfg.server_http.clone(),
        (*token).clone(),
        cfg.read_plan_ttl_ms,
        Arc::clone(&metrics),
    )?);

    // Discover authoritative storage layout from dtfs-server (with bounded startup retries).
    let layout = {
        let mut last_err = None;
        let mut found = None;
        for attempt in 0..30 {
            match meta.get_layout().await {
                Ok(l) => {
                    found = Some(l);
                    break;
                }
                Err(e) => {
                    if attempt == 0 || attempt % 5 == 0 {
                        eprintln!(
                            "dtfs-clientd waiting for dtfs-server layout ({}): {e}",
                            cfg.server_http
                        );
                    }
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
        match found {
            Some(l) => l,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    dtfs_proto_types::Error::new(libc::EHOSTUNREACH, "unable to fetch direct layout")
                }))
            }
        }
    };

    let bos = Arc::new(BosPool::from_config_and_layout(
        &cfg,
        &layout,
        Arc::clone(&metrics),
    )?);
    let engine = DataEngine::new(
        Arc::clone(&cfg),
        meta,
        bos,
        cache,
        Arc::clone(&metrics),
        layout.max_pack_bytes,
    )?;
    if let Some(policy) = layout.policy.as_ref() {
        engine.apply_effective_policy(policy);
    }

    let dtf1_listener = TcpListener::bind(&cfg.listen_dtf1).await?;
    let http_listener = TcpListener::bind(&cfg.listen_http).await?;
    let max_rss_bytes = resolve_max_rss_bytes(
        (cfg.max_rss_bytes > 0).then_some(cfg.max_rss_bytes),
        DEFAULT_CLIENTD_MAX_RSS_BYTES,
    );
    eprintln!(
        "dtfs-clientd ready: dtf1={} http={} server={} layout_epoch={} targets={} pack_target={}B max_rss={}B",
        cfg.listen_dtf1,
        cfg.listen_http,
        cfg.server_http,
        layout.layout_epoch,
        layout.targets.len(),
        cfg.pack_target_bytes,
        max_rss_bytes
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Spawn unified 500ms RSS governor.
    let rss_gov = RssGovernor::new(max_rss_bytes);
    let rss_handle = rss_gov.spawn(
        DataEngineRssHooks::new(Arc::clone(&engine)),
        shutdown_rx.clone(),
    );

    // Spawn background flush task.
    let flush_handle = spawn_background_flusher(
        Arc::clone(&engine),
        Arc::clone(&metrics),
        cfg.flush_interval_ms,
        shutdown_rx.clone(),
    );

    // Spawn HTTP observability server (/healthz, /metrics, POST /debug/drop-cache).
    let http_engine = Arc::clone(&engine);
    let http_shutdown = shutdown_rx.clone();
    let http_handle = tokio::spawn(async move {
        let _ = serve_http(http_listener, http_engine, http_shutdown).await;
    });

    // Spawn DTF1 loopback server.
    let dtf1_engine = Arc::clone(&engine);
    let dtf1_token = Arc::clone(&token);
    let dtf1_shutdown = shutdown_rx.clone();
    let dtf1_handle = tokio::spawn(async move {
        let _ = dtf1::serve_listener(dtf1_listener, dtf1_engine, dtf1_token, dtf1_shutdown).await;
    });

    // Wait for SIGINT or SIGTERM.
    wait_for_shutdown_signal().await;
    eprintln!("dtfs-clientd shutting down, flushing dirty writes...");
    let _ = shutdown_tx.send(true);
    let _ = dtf1_handle.await;
    let _ = flush_handle.await;
    let _ = rss_handle.await;
    match tokio::time::timeout(Duration::from_secs(25), engine.flush(0, true)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("dtfs-clientd final flush error: {e}"),
        Err(_) => eprintln!("dtfs-clientd final flush timed out after 25s; exiting"),
    }
    let _ = http_handle.await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
