use anyhow::{Context, ensure};
use clap::Parser;
use futures_util::{StreamExt, stream::FuturesUnordered};
use http::{HeaderValue, header::AUTHORIZATION};
use std::time::{Duration, Instant};
use tokio_tungstenite::{connect_async, tungstenite::client::IntoClientRequest};

#[derive(Parser)]
#[command(about = "Bounded HTTP and authenticated WebSocket load smoke test")]
struct Args {
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,
    #[arg(long, default_value_t = 1000)]
    requests: usize,
    #[arg(long, default_value_t = 50)]
    concurrency: usize,
    #[arg(long, default_value_t = 0)]
    websocket_connections: usize,
    #[arg(long, env = "DODOMLS_ACCESS_TOKEN")]
    access_token: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    ensure!(args.requests > 0, "requests must be positive");
    ensure!(args.concurrency > 0, "concurrency must be positive");
    ensure!(
        args.websocket_connections == 0 || args.access_token.is_some(),
        "--access-token is required for WebSocket load"
    );

    run_http(&args.server, args.requests, args.concurrency).await?;
    if args.websocket_connections > 0 {
        run_websockets(
            &args.server,
            args.access_token.as_deref().expect("validated token"),
            args.websocket_connections,
            args.concurrency,
        )
        .await?;
    }
    Ok(())
}

async fn run_http(server: &str, requests: usize, concurrency: usize) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(concurrency)
        .timeout(Duration::from_secs(10))
        .build()?;
    let url = format!("{}/healthz", server.trim_end_matches('/'));
    let started = Instant::now();
    let mut latencies = Vec::with_capacity(requests);
    let mut completed = 0;
    while completed < requests {
        let batch = (requests - completed).min(concurrency);
        let mut pending = FuturesUnordered::new();
        for _ in 0..batch {
            let client = client.clone();
            let url = url.clone();
            pending.push(async move {
                let request_started = Instant::now();
                let status = client.get(url).send().await?.status();
                anyhow::ensure!(status.is_success(), "health request returned {status}");
                Ok::<_, anyhow::Error>(request_started.elapsed())
            });
        }
        while let Some(result) = pending.next().await {
            latencies.push(result?);
        }
        completed += batch;
    }
    latencies.sort_unstable();
    let p50 = latencies[latencies.len() / 2];
    let p95 = latencies[(latencies.len() * 95 / 100).min(latencies.len() - 1)];
    let elapsed = started.elapsed();
    println!(
        "http_requests={requests} concurrency={concurrency} elapsed_ms={} requests_per_second={:.1} p50_ms={:.2} p95_ms={:.2}",
        elapsed.as_millis(),
        requests as f64 / elapsed.as_secs_f64(),
        p50.as_secs_f64() * 1000.0,
        p95.as_secs_f64() * 1000.0,
    );
    Ok(())
}

async fn run_websockets(
    server: &str,
    token: &str,
    connections: usize,
    concurrency: usize,
) -> anyhow::Result<()> {
    let websocket_url = format!(
        "{}/v1/realtime",
        server
            .trim_end_matches('/')
            .replacen("https://", "wss://", 1)
            .replacen("http://", "ws://", 1)
    );
    let started = Instant::now();
    let mut sockets = Vec::with_capacity(connections);
    while sockets.len() < connections {
        let batch = (connections - sockets.len()).min(concurrency);
        let mut pending = FuturesUnordered::new();
        for _ in 0..batch {
            let url = websocket_url.clone();
            let authorization = HeaderValue::from_str(&format!("Bearer {token}"))?;
            pending.push(async move {
                let mut request = url.into_client_request()?;
                request.headers_mut().insert(AUTHORIZATION, authorization);
                let (mut socket, response) =
                    tokio::time::timeout(Duration::from_secs(10), connect_async(request))
                        .await
                        .context("WebSocket handshake timed out")??;
                anyhow::ensure!(
                    response.status().as_u16() == 101,
                    "WebSocket handshake failed"
                );
                let ready = tokio::time::timeout(Duration::from_secs(5), socket.next())
                    .await
                    .context("WebSocket ready frame timed out")?
                    .context("WebSocket closed before ready frame")??;
                anyhow::ensure!(ready.is_text(), "expected WebSocket ready text frame");
                Ok::<_, anyhow::Error>(socket)
            });
        }
        while let Some(result) = pending.next().await {
            sockets.push(result?);
        }
    }
    println!(
        "websocket_connections={} concurrency={} connect_elapsed_ms={}",
        sockets.len(),
        concurrency,
        started.elapsed().as_millis()
    );
    for mut socket in sockets {
        let _ = socket.close(None).await;
    }
    Ok(())
}
