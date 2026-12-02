/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is dual-licensed under either the MIT license found in the
 * LICENSE-MIT file in the root directory of this source tree or the Apache
 * License, Version 2.0 found in the LICENSE-APACHE file in the root directory
 * of this source tree. You may select, at your option, one of the
 * above-listed licenses.
 */

//! What the client does when its connection to the remote-execution server
//! dies silently (no FIN, no RST: an uplink drop) or when the server stops
//! feeding one stream while the connection lives.
//!
//! Every test runs on tokio's paused clock against the stand-in farm of
//! `stand_in`: minutes of keepalive and progress intervals pass without real
//! sleeps, and the times asserted are the clock's, not the machine's.

use std::time::Duration;

use futures::StreamExt;
use futures::stream::BoxStream;
use tokio::time::Instant;

use super::InjectHeadersInterceptor;
use super::RECapabilities;
use super::REClient;
use super::reattach::ReattachPolicy;
use super::stand_in;
use super::stand_in::FarmConfig;
use super::stand_in::WaitMode;
use super::tests::test_re_runtime_opts;
use crate::TDigest;
use crate::metadata::RemoteExecutionMetadata;
use crate::names::BlobNames;
use crate::pool::ChannelConfig;
use crate::pool::ChannelPool;
use crate::pool::PoolConfig;
use crate::request::DownloadRequest;
use crate::request::ExecuteRequest;
use crate::request::InlinedBlobWithDigest;
use crate::request::UploadRequest;
use crate::response::ExecuteWithProgressResponse;

/// The address the client is configured with; it names the farm in errors.
const FARM: &str = "grpc://farm.test:8980";

/// buck2's default HTTP/2 keepalive: a PING once nothing was read for 30 s,
/// and 10 s for its answer.
const DEFAULT_KEEPALIVE: (u64, u64) = (30, 10);

/// The keepalive of the CI runs that hung: 60 s for a PING's answer, so that
/// a PING queued behind uploads on a slow uplink is not taken for a dead
/// connection.
const SLOW_UPLINK_KEEPALIVE: (u64, u64) = (30, 60);

/// How often the farm sends each open stream its operation again.
const PROGRESS: Duration = Duration::from_secs(30);

/// How long a test lets an execution wait before calling it hung.
const HOUR: Duration = Duration::from_secs(3600);

fn farm(action: Duration, progress: Option<Duration>, wait: WaitMode) -> FarmConfig {
    FarmConfig {
        action,
        progress,
        wait,
        lose_execute_streams: false,
        read_ends_unavailable: false,
    }
}

fn client(network: &stand_in::Network, keepalive: (u64, u64)) -> REClient {
    client_with_pool(network, keepalive, 1)
}

/// A client whose pool holds `connections` channels to the farm.
fn client_with_pool(
    network: &stand_in::Network,
    keepalive: (u64, u64),
    connections: usize,
) -> REClient {
    build_client(network, keepalive, ReattachPolicy::default(), connections)
}

/// A client that follows lost executions by `reattach`.
fn client_with(
    network: &stand_in::Network,
    keepalive: (u64, u64),
    reattach: ReattachPolicy,
) -> REClient {
    build_client(network, keepalive, reattach, 1)
}

fn build_client(
    network: &stand_in::Network,
    keepalive: (u64, u64),
    reattach: ReattachPolicy,
    connections: usize,
) -> REClient {
    let mut runtime_opts = test_re_runtime_opts();
    runtime_opts.reattach = reattach;
    let pool = ChannelPool::new(
        PoolConfig {
            min_connections: connections,
            max_connections: connections,
            max_concurrency_per_connection: 100,
        },
        ChannelConfig::stand_in(network.clone(), keepalive.0, keepalive.1),
    );
    REClient::new(
        runtime_opts,
        RECapabilities {
            // Blobs of 8 bytes or more go through ByteStream, smaller ones
            // through BatchReadBlobs.
            max_total_batch_size: 8,
            supported_compressors: Vec::new(),
        },
        BlobNames::sha256(None),
        None,
        pool,
        4 * 1024 * 1024,
        InjectHeadersInterceptor::new(&[]).expect("no headers to check"),
        FARM.to_owned(),
        FARM.to_owned(),
        FARM.to_owned(),
    )
}

fn action() -> TDigest {
    TDigest {
        hash: "ab".repeat(32),
        size_in_bytes: 142,
        ..Default::default()
    }
}

fn execute_request() -> ExecuteRequest {
    ExecuteRequest {
        action_digest: action(),
        ..Default::default()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Progress,
    Completed { exit_code: i32 },
    Failed(String),
}

/// Reads an execution's stream until its result or its error, noting when
/// each message arrived.
async fn watch(
    mut stream: BoxStream<'static, anyhow::Result<ExecuteWithProgressResponse>>,
) -> Vec<(Instant, Event)> {
    let mut seen = Vec::new();
    while let Some(item) = stream.next().await {
        let event = match item {
            Ok(response) => match response.execute_response {
                Some(response) => Event::Completed {
                    exit_code: response.action_result.exit_code,
                },
                None => Event::Progress,
            },
            Err(e) => Event::Failed(format!("{e:#}")),
        };
        let end = event != Event::Progress;
        seen.push((Instant::now(), event));
        if end {
            break;
        }
    }
    seen
}

/// Starts executing the action and reads its stream in the background.
async fn start_execution(
    client: &REClient,
) -> anyhow::Result<tokio::task::JoinHandle<Vec<(Instant, Event)>>> {
    let stream = client
        .execute_with_progress(&RemoteExecutionMetadata::default(), execute_request())
        .await?;
    Ok(tokio::spawn(watch(stream)))
}

/// Waits for the background reader, for at most an hour of the clock.
async fn finish(reader: tokio::task::JoinHandle<Vec<(Instant, Event)>>) -> Vec<(Instant, Event)> {
    match tokio::time::timeout(HOUR, reader).await {
        Ok(seen) => seen.expect("the stream reader panicked"),
        Err(_) => panic!("the execution was still waiting after an hour"),
    }
}

/// Asserts that the stream ended with the one result and no error.
fn assert_completed_once(seen: &[(Instant, Event)]) {
    let events: Vec<&Event> = seen.iter().map(|(_, e)| e).collect();
    let failures: Vec<&&Event> = events
        .iter()
        .filter(|e| matches!(e, Event::Failed(_)))
        .collect();
    assert!(failures.is_empty(), "the execution failed: {failures:?}");
    let completed = events
        .iter()
        .filter(|e| matches!(e, Event::Completed { .. }))
        .count();
    assert_eq!(completed, 1, "events: {events:?}");
    assert_eq!(events.last(), Some(&&Event::Completed { exit_code: 0 }));
}

/// The time of the last message before the stream's end.
fn last_progress(seen: &[(Instant, Event)]) -> Instant {
    seen.iter()
        .rev()
        .find(|(_, e)| *e == Event::Progress)
        .map(|(at, _)| *at)
        .expect("no progress message arrived")
}

/// The connection dies silently while the action runs on the farm, which
/// keeps running it. The client must notice, re-attach on a new connection
/// with WaitExecution, and get the action's one result when the action ends,
/// without sending the action again.
async fn execution_survives_silent_death(keepalive: (u64, u64)) -> anyhow::Result<()> {
    let action_time = Duration::from_secs(600);
    let (network, farm) = stand_in::start(
        farm(action_time, Some(PROGRESS), WaitMode::Answer),
        Vec::new(),
    );
    let client = client(&network, keepalive);
    let started = Instant::now();
    let reader = start_execution(&client).await?;

    tokio::time::sleep(Duration::from_secs(95)).await;
    let cut = Instant::now();
    network.cut();
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(farm.execute_calls().len(), 1, "the action was sent once");
    assert_eq!(farm.runs(), 1, "the action ran once");
    let reattached = *farm
        .wait_calls()
        .first()
        .expect("the client re-attached with WaitExecution");
    // Detected by keepalive or by the 60 s progress bound of the last
    // message, which came at most 30 s before the cut; re-attached within one
    // more bound (an attempt made while the dead connection is still open
    // waits on it until keepalive closes it) and the backoffs of two attempts
    // (1 s and 2 s, each with up to 50 ms jitter).
    assert!(
        reattached - cut <= Duration::from_secs(2 * 60 + 4),
        "re-attached {:?} after the cut",
        reattached - cut
    );
    assert!(
        network.connections() >= 2,
        "the re-attach used a new connection"
    );
    let (done, _) = seen.last().expect("the stream ended");
    assert!(
        *done - started <= action_time + Duration::from_secs(1),
        "the result came {:?} after the start, not when the action ended",
        *done - started
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn execution_survives_silent_death_with_default_keepalive() -> anyhow::Result<()> {
    execution_survives_silent_death(DEFAULT_KEEPALIVE).await
}

/// With 60 s for a PING's answer the dead connection is still open when the
/// progress bound runs out: the first attempt to re-attach waits on it until
/// keepalive closes it, and the next one goes out on a new connection.
#[tokio::test(start_paused = true)]
async fn execution_survives_silent_death_with_slow_uplink_keepalive() -> anyhow::Result<()> {
    execution_survives_silent_death(SLOW_UPLINK_KEEPALIVE).await
}

/// The farm drops off the network for longer than the client's total bound:
/// the execution fails at that bound, saying which farm went silent and for
/// how long. The bound counts from the loss, which the client notices within
/// the 60 s progress bound of the last message.
#[tokio::test(start_paused = true)]
async fn execution_fails_within_the_bound_when_the_farm_is_gone() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(
            Duration::from_secs(3 * 3600),
            Some(PROGRESS),
            WaitMode::Answer,
        ),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;

    tokio::time::sleep(Duration::from_secs(95)).await;
    network.farm_gone();
    let seen = finish(reader).await;

    let (failed_at, last) = seen.last().expect("the stream ended");
    let Event::Failed(message) = last else {
        panic!("the execution did not fail: {seen:?}");
    };
    let silent = *failed_at - last_progress(&seen);
    assert!(
        silent >= Duration::from_secs(300) && silent <= Duration::from_secs(361),
        "failed after {silent:?} of silence, not 300 s after the loss"
    );
    assert!(
        message.contains(FARM),
        "the error names the farm: {message}"
    );
    assert!(
        message.contains(&format!("nothing heard for {} s", silent.as_secs())),
        "the error says how long the farm was silent: {message}"
    );
    assert_eq!(farm.runs(), 1);
    Ok(())
}

/// A slow action on a live connection, its progress arriving every 30 s, is
/// never cut, however long past the client's bounds it runs.
#[tokio::test(start_paused = true)]
async fn slow_action_with_progress_is_never_cut() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(
            Duration::from_secs(50 * 60),
            Some(PROGRESS),
            WaitMode::Answer,
        ),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(farm.execute_calls().len(), 1);
    assert_eq!(
        farm.wait_calls().len(),
        0,
        "a live stream is never re-attached"
    );
    assert_eq!(network.connections(), 1, "the one connection stayed up");
    Ok(())
}

/// A slow action on a live connection to a server that sends nothing between
/// stage changes: each progress bound costs one WaitExecution, which the
/// server answers at once, and the action is neither cut nor sent again.
#[tokio::test(start_paused = true)]
async fn slow_action_on_a_quiet_server_is_never_cut() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(1800), None, WaitMode::Answer),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(farm.execute_calls().len(), 1, "the action was sent once");
    assert_eq!(farm.runs(), 1);
    Ok(())
}

/// The connection stays alive (PINGs answered) but the farm stops feeding
/// the Execute stream, while the operation runs on: keepalive cannot see
/// this, so the client waits until the progress bound and re-attaches.
#[tokio::test(start_paused = true)]
async fn execution_survives_a_lost_stream_on_a_live_connection() -> anyhow::Result<()> {
    let action_time = Duration::from_secs(600);
    let mut config = farm(action_time, Some(PROGRESS), WaitMode::Answer);
    config.lose_execute_streams = true;
    let (network, farm) = stand_in::start(config, Vec::new());
    let client = client(&network, DEFAULT_KEEPALIVE);
    let started = Instant::now();
    let reader = start_execution(&client).await?;
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(farm.execute_calls().len(), 1, "the action was sent once");
    assert_eq!(farm.runs(), 1);
    let reattached = *farm.wait_calls().first().expect("re-attached");
    // The 60 s progress bound, then a 1 s backoff with up to 50 ms jitter.
    assert!(
        reattached - started <= Duration::from_secs(62),
        "re-attached {:?} after the last message",
        reattached - started
    );
    Ok(())
}

/// The farm forgets the operation while the connection is dead: the
/// re-attach is NOT_FOUND, so the client sends the action again, which is the
/// only way to get a result.
#[tokio::test(start_paused = true)]
async fn execution_is_sent_again_when_the_farm_forgot_it() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(600), Some(PROGRESS), WaitMode::Answer),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;

    tokio::time::sleep(Duration::from_secs(95)).await;
    network.cut();
    farm.forget();
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(
        farm.wait_calls().len(),
        1,
        "one re-attach, answered NOT_FOUND"
    );
    assert_eq!(farm.execute_calls().len(), 2);
    assert_eq!(farm.runs(), 2);
    Ok(())
}

/// A server without WaitExecution: after a silent death the client re-attaches
/// by sending the same Execute, which the server joins onto the running
/// operation.
#[tokio::test(start_paused = true)]
async fn execution_reattaches_with_execute_when_wait_is_unimplemented() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(
            Duration::from_secs(600),
            Some(PROGRESS),
            WaitMode::Unimplemented,
        ),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;

    tokio::time::sleep(Duration::from_secs(95)).await;
    network.cut();
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(farm.wait_calls().len(), 1, "WaitExecution is tried once");
    assert_eq!(
        farm.execute_calls().len(),
        2,
        "then the Execute is sent again"
    );
    assert_eq!(farm.runs(), 1, "and joins the running operation");
    Ok(())
}

/// Every re-attach is refused: the client stops after its 10 attempts, well
/// before the total bound, and says so.
#[tokio::test(start_paused = true)]
async fn execution_fails_after_the_attempts_bound() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(
            Duration::from_secs(3600),
            Some(PROGRESS),
            WaitMode::Unavailable,
        ),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;

    tokio::time::sleep(Duration::from_secs(95)).await;
    network.cut();
    let seen = finish(reader).await;

    let (_, last) = seen.last().expect("the stream ended");
    let Event::Failed(message) = last else {
        panic!("the execution did not fail: {seen:?}");
    };
    assert!(
        message.contains("10 attempts to re-attach failed"),
        "the error gives the attempts: {message}"
    );
    assert!(
        message.contains("the farm is draining"),
        "and the last error: {message}"
    );
    assert_eq!(farm.wait_calls().len(), 10);
    Ok(())
}

/// A download in flight when the connection dies silently: keepalive ends the
/// connection, and the read is retried on a new one.
#[tokio::test(start_paused = true)]
async fn download_survives_silent_death() -> anyhow::Result<()> {
    let blob: Vec<u8> = (0..64u8).collect();
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(1), None, WaitMode::Answer),
        blob.clone(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let digest = TDigest {
        hash: "cd".repeat(32),
        size_in_bytes: blob.len() as i64,
        ..Default::default()
    };
    let stalled = farm.transfer_stalled.clone();
    let download = client.download(
        &RemoteExecutionMetadata::default(),
        DownloadRequest {
            inlined_digests: Some(vec![digest]),
            ..Default::default()
        },
    );
    let cut = async {
        stalled.notified().await;
        let cut = Instant::now();
        network.cut();
        cut
    };
    let (response, cut) = tokio::time::timeout(HOUR, futures::future::join(download, cut))
        .await
        .expect("the download was still waiting after an hour");
    let response = response?;

    let blobs = response.inlined_blobs.expect("inlined blobs");
    assert_eq!(blobs.len(), 1);
    assert_eq!(blobs[0].blob, blob);
    assert_eq!(farm.read_calls(), 2, "read once more on a new connection");
    assert!(
        Instant::now() - cut <= Duration::from_secs(41),
        "keepalive bound"
    );
    Ok(())
}

/// An upload in flight when the connection dies silently: keepalive ends the
/// connection, and the write is retried on a new one.
#[tokio::test(start_paused = true)]
async fn upload_survives_silent_death() -> anyhow::Result<()> {
    let blob: Vec<u8> = (0..64u8).collect();
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(1), None, WaitMode::Answer),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let digest = TDigest {
        hash: "ef".repeat(32),
        size_in_bytes: blob.len() as i64,
        ..Default::default()
    };
    let stalled = farm.transfer_stalled.clone();
    let upload = client.upload(
        &RemoteExecutionMetadata::default(),
        UploadRequest {
            inlined_blobs_with_digest: Some(vec![InlinedBlobWithDigest {
                blob: blob.clone(),
                digest,
                ..Default::default()
            }]),
            ..Default::default()
        },
    );
    let cut = async {
        stalled.notified().await;
        let cut = Instant::now();
        network.cut();
        cut
    };
    let (response, cut) = tokio::time::timeout(HOUR, futures::future::join(upload, cut))
        .await
        .expect("the upload was still waiting after an hour");
    response?;

    assert_eq!(farm.written(), vec![blob], "the farm has the whole blob");
    assert_eq!(
        farm.write_calls(),
        2,
        "written once more on a new connection"
    );
    assert!(
        Instant::now() - cut <= Duration::from_secs(41),
        "keepalive bound"
    );
    Ok(())
}

/// With no attempts allowed, the first loss fails the execution, with the
/// same line.
#[tokio::test(start_paused = true)]
async fn execution_fails_at_the_first_loss_without_attempts() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(600), Some(PROGRESS), WaitMode::Answer),
        Vec::new(),
    );
    let policy = ReattachPolicy {
        attempts: 0,
        ..ReattachPolicy::default()
    };
    let client = client_with(&network, DEFAULT_KEEPALIVE, policy);
    let reader = start_execution(&client).await?;

    tokio::time::sleep(Duration::from_secs(95)).await;
    network.cut();
    let seen = finish(reader).await;

    let (_, last) = seen.last().expect("the stream ended");
    let Event::Failed(message) = last else {
        panic!("the execution did not fail: {seen:?}");
    };
    assert!(
        message.contains("0 attempts to re-attach failed"),
        "the error gives the attempts: {message}"
    );
    assert!(
        message.contains(FARM),
        "the error names the farm: {message}"
    );
    assert_eq!(farm.wait_calls().len(), 0);
    Ok(())
}

/// With the progress bound off, a stream that fails with a transport error
/// is still re-attached.
#[tokio::test(start_paused = true)]
async fn execution_reattaches_after_an_error_without_the_progress_bound() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(600), Some(PROGRESS), WaitMode::Answer),
        Vec::new(),
    );
    let policy = ReattachPolicy {
        progress_timeout: None,
        ..ReattachPolicy::default()
    };
    let client = client_with(&network, DEFAULT_KEEPALIVE, policy);
    let reader = start_execution(&client).await?;

    tokio::time::sleep(Duration::from_secs(95)).await;
    network.cut();
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(farm.execute_calls().len(), 1);
    assert_eq!(farm.wait_calls().len(), 1);
    Ok(())
}

/// A stream that was quiet for longer than the total bound, on a server that
/// sends only stage changes and with the progress bound off, and that then
/// fails with a transport error, still gets its attempts: the total bound
/// counts from the loss, not from the last message.
#[tokio::test(start_paused = true)]
async fn a_long_quiet_stream_that_then_fails_is_reattached() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(1800), None, WaitMode::Answer),
        Vec::new(),
    );
    let policy = ReattachPolicy {
        progress_timeout: None,
        ..ReattachPolicy::default()
    };
    let client = client_with(&network, DEFAULT_KEEPALIVE, policy);
    let reader = start_execution(&client).await?;

    tokio::time::sleep(Duration::from_secs(1200)).await;
    network.cut();
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(farm.execute_calls().len(), 1, "the action was sent once");
    assert_eq!(farm.wait_calls().len(), 1, "and re-attached once");
    assert_eq!(farm.runs(), 1);
    Ok(())
}

/// On a server that sends only stage changes, every progress bound re-attaches,
/// and the quiet stream stays open until the new one answers: the running
/// operation never has no stream watching it, which a server may take as the
/// client having gone and cancel it.
#[tokio::test(start_paused = true)]
async fn a_quiet_operation_is_never_left_unwatched() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(600), None, WaitMode::Answer),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert!(
        !farm.wait_calls().is_empty(),
        "the quiet stream was re-attached"
    );
    assert!(
        !farm.left_unwatched(),
        "the operation was left with no open stream"
    );
    assert_eq!(farm.execute_calls().len(), 1);
    assert_eq!(farm.runs(), 1);
    Ok(())
}

/// A server that refuses WaitExecution (here PERMISSION_DENIED) while the
/// stream is only quiet: the client waits on that stream, as without the
/// progress bound, and the action completes rather than failing.
#[tokio::test(start_paused = true)]
async fn a_quiet_stream_is_kept_when_wait_execution_is_refused() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(600), None, WaitMode::Denied),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(
        farm.wait_calls().len(),
        1,
        "tried once, then no more progress bound"
    );
    assert_eq!(farm.execute_calls().len(), 1);
    assert!(!farm.left_unwatched());
    Ok(())
}

/// A server without WaitExecution, while the stream is only quiet: the client
/// waits on that stream rather than sending the Execute again.
#[tokio::test(start_paused = true)]
async fn a_quiet_stream_is_kept_when_wait_execution_is_unimplemented() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(600), None, WaitMode::Unimplemented),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert_eq!(farm.wait_calls().len(), 1, "tried once");
    assert_eq!(
        farm.execute_calls().len(),
        1,
        "the Execute was not sent again"
    );
    assert_eq!(farm.runs(), 1);
    Ok(())
}

/// The farm forgets an operation whose stream is quiet: the re-attach is
/// NOT_FOUND, so the client sends the action again and gets the new run's
/// result, leaving the stream of the forgotten operation.
#[tokio::test(start_paused = true)]
async fn a_quiet_operation_the_farm_forgot_is_sent_again() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(600), None, WaitMode::Answer),
        Vec::new(),
    );
    let client = client(&network, DEFAULT_KEEPALIVE);
    let reader = start_execution(&client).await?;

    tokio::time::sleep(Duration::from_secs(30)).await;
    farm.forget();
    let seen = finish(reader).await;

    assert_completed_once(&seen);
    assert!(
        !farm.wait_calls().is_empty(),
        "re-attached, answered NOT_FOUND"
    );
    assert_eq!(farm.execute_calls().len(), 2);
    assert_eq!(farm.runs(), 2);
    Ok(())
}

/// How many channels the pool of the front-end update tests holds: more than
/// the 5 attempts that `retry` gives an error the server saw.
const UPDATE_CHANNELS: usize = 8;

/// Opens one Execute on each of the pool's channels, each of a long action
/// whose stream stays open, then updates the farm's front end: the old server
/// sends GOAWAY on every connection and keeps serving those streams. Each of
/// these connections now drops, unsent, the next request handed to it.
async fn connections_told_to_go_away(
    network: &stand_in::Network,
    farm: &stand_in::Farm,
    client: &REClient,
) -> anyhow::Result<Vec<BoxStream<'static, anyhow::Result<ExecuteWithProgressResponse>>>> {
    let mut streams = Vec::new();
    for _ in 0..UPDATE_CHANNELS {
        let mut stream = client
            .execute_with_progress(&RemoteExecutionMetadata::default(), execute_request())
            .await?;
        stream.next().await.expect("a first message")?;
        streams.push(stream);
    }
    assert_eq!(
        network.connections(),
        UPDATE_CHANNELS,
        "one connection each"
    );
    stand_in::update(network, farm);
    // Lets every connection take its GOAWAY in.
    tokio::time::sleep(Duration::from_secs(1)).await;
    Ok(streams)
}

/// A BatchReadBlobs queued on connections that were just told to go away is
/// dropped by the client unsent, once per connection: it is sent again on a
/// new connection, the download succeeds, and the farm saw the call once.
#[tokio::test(start_paused = true)]
async fn batch_download_goes_through_a_front_end_update() -> anyhow::Result<()> {
    let blob = vec![1u8, 2, 3, 4];
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(3600), Some(PROGRESS), WaitMode::Answer),
        blob.clone(),
    );
    let client = client_with_pool(&network, DEFAULT_KEEPALIVE, UPDATE_CHANNELS);
    let _streams = connections_told_to_go_away(&network, &farm, &client).await?;

    let digest = TDigest {
        hash: "12".repeat(32),
        size_in_bytes: blob.len() as i64,
        ..Default::default()
    };
    let response = tokio::time::timeout(
        HOUR,
        client.download(
            &RemoteExecutionMetadata::default(),
            DownloadRequest {
                inlined_digests: Some(vec![digest]),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("the download was still waiting after an hour")?;

    let blobs = response.inlined_blobs.expect("inlined blobs");
    assert_eq!(blobs.len(), 1);
    assert_eq!(blobs[0].blob, blob);
    assert_eq!(
        farm.batch_read_calls(),
        1,
        "the dropped requests never reached the farm"
    );
    Ok(())
}

/// The same for opening an Execute: it is sent again until it goes out, and
/// the farm sees it once.
#[tokio::test(start_paused = true)]
async fn execute_goes_through_a_front_end_update() -> anyhow::Result<()> {
    let (network, farm) = stand_in::start(
        farm(Duration::from_secs(3600), Some(PROGRESS), WaitMode::Answer),
        Vec::new(),
    );
    let client = client_with_pool(&network, DEFAULT_KEEPALIVE, UPDATE_CHANNELS);
    let _streams = connections_told_to_go_away(&network, &farm, &client).await?;
    let before = farm.execute_calls().len();

    let mut stream = tokio::time::timeout(
        HOUR,
        client.execute_with_progress(&RemoteExecutionMetadata::default(), execute_request()),
    )
    .await
    .expect("the Execute was still waiting after an hour")?;
    let first = tokio::time::timeout(HOUR, stream.next())
        .await
        .expect("the Execute was still waiting after an hour")
        .expect("a first message");

    if let Err(e) = &first {
        panic!("the Execute failed: {e:#}");
    }
    assert_eq!(
        farm.execute_calls().len(),
        before + 1,
        "the dropped requests never reached the farm"
    );
    Ok(())
}

/// A ByteStream read that the server ends with UNAVAILABLE part way, as a
/// server stopping hard answers a call it has begun, is read again.
#[tokio::test(start_paused = true)]
async fn download_ended_unavailable_is_read_again() -> anyhow::Result<()> {
    let blob: Vec<u8> = (0..64u8).collect();
    let mut config = farm(Duration::from_secs(1), None, WaitMode::Answer);
    config.read_ends_unavailable = true;
    let (network, farm) = stand_in::start(config, blob.clone());
    let client = client(&network, DEFAULT_KEEPALIVE);
    let digest = TDigest {
        hash: "34".repeat(32),
        size_in_bytes: blob.len() as i64,
        ..Default::default()
    };
    let response = tokio::time::timeout(
        HOUR,
        client.download(
            &RemoteExecutionMetadata::default(),
            DownloadRequest {
                inlined_digests: Some(vec![digest]),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("the download was still waiting after an hour")?;

    let blobs = response.inlined_blobs.expect("inlined blobs");
    assert_eq!(blobs[0].blob, blob);
    assert_eq!(farm.read_calls(), 2, "read again after UNAVAILABLE");
    Ok(())
}
