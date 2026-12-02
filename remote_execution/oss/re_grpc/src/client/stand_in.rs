/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is dual-licensed under either the MIT license found in the
 * LICENSE-MIT file in the root directory of this source tree or the Apache
 * License, Version 2.0 found in the LICENSE-APACHE file in the root directory
 * of this source tree. You may select, at your option, one of the
 * above-listed licenses.
 */

//! A stand-in remote-execution server ("farm") and the network between it and
//! the client, for tests of what the client does when a connection dies.
//!
//! Connections are in-memory pipes. A test can cut them the way an uplink drop
//! cuts a TCP connection: no FIN and no RST reach either side, bytes the
//! client writes vanish, and nothing more arrives for it to read. Everything
//! runs on tokio's clock, so a test that pauses the clock waits minutes of
//! keepalive and progress intervals without sleeping and without racing real
//! timers.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;

use futures::StreamExt;
use futures::stream::BoxStream;
use hyper_util::rt::TokioIo;
use prost::Message;
use re_grpc_proto::build::bazel::remote::execution::v2::ActionResult;
use re_grpc_proto::build::bazel::remote::execution::v2::BatchReadBlobsRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::BatchReadBlobsResponse;
use re_grpc_proto::build::bazel::remote::execution::v2::BatchUpdateBlobsRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::BatchUpdateBlobsResponse;
use re_grpc_proto::build::bazel::remote::execution::v2::ExecuteOperationMetadata;
use re_grpc_proto::build::bazel::remote::execution::v2::ExecuteRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::ExecuteResponse;
use re_grpc_proto::build::bazel::remote::execution::v2::ExecutedActionMetadata;
use re_grpc_proto::build::bazel::remote::execution::v2::FindMissingBlobsRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::FindMissingBlobsResponse;
use re_grpc_proto::build::bazel::remote::execution::v2::GetChunkMappingRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::GetChunkMappingResponse;
use re_grpc_proto::build::bazel::remote::execution::v2::GetTreeRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::GetTreeResponse;
use re_grpc_proto::build::bazel::remote::execution::v2::RegisterChunkMappingRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::RegisterChunkMappingResponse;
use re_grpc_proto::build::bazel::remote::execution::v2::SpliceBlobRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::SpliceBlobResponse;
use re_grpc_proto::build::bazel::remote::execution::v2::SplitBlobRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::SplitBlobResponse;
use re_grpc_proto::build::bazel::remote::execution::v2::WaitExecutionRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::batch_read_blobs_response;
use re_grpc_proto::build::bazel::remote::execution::v2::content_addressable_storage_server::ContentAddressableStorage;
use re_grpc_proto::build::bazel::remote::execution::v2::content_addressable_storage_server::ContentAddressableStorageServer;
use re_grpc_proto::build::bazel::remote::execution::v2::execution_server::Execution;
use re_grpc_proto::build::bazel::remote::execution::v2::execution_server::ExecutionServer;
use re_grpc_proto::build::bazel::remote::execution::v2::execution_stage;
use re_grpc_proto::google::bytestream::QueryWriteStatusRequest;
use re_grpc_proto::google::bytestream::QueryWriteStatusResponse;
use re_grpc_proto::google::bytestream::ReadRequest;
use re_grpc_proto::google::bytestream::ReadResponse;
use re_grpc_proto::google::bytestream::WriteRequest;
use re_grpc_proto::google::bytestream::WriteResponse;
use re_grpc_proto::google::bytestream::byte_stream_server::ByteStream;
use re_grpc_proto::google::bytestream::byte_stream_server::ByteStreamServer;
use re_grpc_proto::google::longrunning::Operation;
use re_grpc_proto::google::longrunning::operation;
use tokio::io::AsyncRead;
use tokio::io::AsyncWrite;
use tokio::io::DuplexStream;
use tokio::io::ReadBuf;
use tokio::sync::Notify;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::Status;

/// One connection's state on the stand-in network.
#[derive(Default)]
struct Link {
    cut: std::sync::atomic::AtomicBool,
}

impl Link {
    fn is_cut(&self) -> bool {
        self.cut.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[derive(Default)]
struct NetworkState {
    links: Vec<Arc<Link>>,
    /// While set, a new connection never completes, as a TCP connect to a
    /// host behind a dead path never does.
    farm_gone: bool,
    /// The farm's ends of cut connections: kept open so that the farm never
    /// sees them close, as it would not over a dead path.
    graveyard: Vec<DuplexStream>,
    /// Where new connections go: the server instance now serving.
    accept: Option<mpsc::UnboundedSender<DuplexStream>>,
    /// Starts the graceful shutdown (GOAWAY) of the server instance now
    /// serving.
    shutdown: Option<oneshot::Sender<()>>,
}

/// The network between the client and the stand-in farm.
#[derive(Clone)]
pub(crate) struct Network {
    state: Arc<Mutex<NetworkState>>,
}

impl Network {
    fn state(&self) -> std::sync::MutexGuard<'_, NetworkState> {
        self.state.lock().expect("network state poisoned")
    }

    /// The connector the client's channels dial with.
    pub(crate) fn connector(
        &self,
    ) -> impl tower::Service<
        http::Uri,
        Response = TokioIo<LinkIo>,
        Error = io::Error,
        Future = futures::future::BoxFuture<'static, io::Result<TokioIo<LinkIo>>>,
    > + Clone
    + Send
    + 'static {
        let network = self.clone();
        tower::service_fn(move |_uri: http::Uri| {
            let network = network.clone();
            let connect: futures::future::BoxFuture<'static, io::Result<TokioIo<LinkIo>>> =
                Box::pin(async move { network.connect().await });
            connect
        })
    }

    async fn connect(&self) -> io::Result<TokioIo<LinkIo>> {
        let farm_gone = self.state().farm_gone;
        if farm_gone {
            futures::future::pending::<()>().await;
        }
        let (client, farm) = tokio::io::duplex(64 * 1024);
        let link = Arc::new(Link::default());
        let accept = {
            let mut state = self.state();
            state.links.push(link.clone());
            state.accept.clone()
        };
        accept
            .ok_or_else(|| io::Error::other("the stand-in farm is not serving"))?
            .send(farm)
            .map_err(|_| io::Error::other("the stand-in farm has stopped"))?;
        Ok(TokioIo::new(LinkIo {
            inner: Some(client),
            link,
            network: self.clone(),
        }))
    }

    /// Kills every open connection silently. New connections still work.
    pub(crate) fn cut(&self) {
        for link in &self.state().links {
            link.cut.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Kills every open connection silently, and from now on no new
    /// connection completes.
    pub(crate) fn farm_gone(&self) {
        self.state().farm_gone = true;
        self.cut();
    }

    /// How many connections the client has opened.
    pub(crate) fn connections(&self) -> usize {
        self.state().links.len()
    }
}

/// The client's end of a stand-in connection.
pub(crate) struct LinkIo {
    inner: Option<DuplexStream>,
    link: Arc<Link>,
    network: Network,
}

impl LinkIo {
    fn inner(&mut self) -> &mut DuplexStream {
        self.inner.as_mut().expect("link used after drop")
    }
}

impl AsyncRead for LinkIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.link.is_cut() {
            // Nothing arrives on a dead path, ever: there is nothing to wake for.
            return Poll::Pending;
        }
        Pin::new(self.inner()).poll_read(cx, buf)
    }
}

impl AsyncWrite for LinkIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.link.is_cut() {
            // The kernel takes the bytes; the dead path drops them.
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(self.inner()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.link.is_cut() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(self.inner()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.link.is_cut() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(self.inner()).poll_shutdown(cx)
    }
}

impl Drop for LinkIo {
    fn drop(&mut self) {
        // A FIN sent over a dead path never arrives: keep the farm's end open.
        if !self.link.is_cut() {
            return;
        }
        if let Some(inner) = self.inner.take() {
            self.network.state().graveyard.push(inner);
        }
    }
}

/// How the stand-in farm answers `WaitExecution`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum WaitMode {
    /// As the Remote Execution API says: the current state at once, then
    /// updates as on `Execute`.
    Answer,
    /// `UNIMPLEMENTED`, as a server without the method answers.
    Unimplemented,
    /// `UNAVAILABLE`, every time.
    Unavailable,
    /// `PERMISSION_DENIED`, as a server whose policy lets a client execute
    /// but not wait on an operation answers.
    Denied,
}

/// What the stand-in farm does.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FarmConfig {
    /// How long the action runs once started.
    pub(crate) action: Duration,
    /// How often each open `Execute` or `WaitExecution` stream is sent the
    /// operation again; `None` sends only stage changes.
    pub(crate) progress: Option<Duration>,
    pub(crate) wait: WaitMode,
    /// The farm loses each `Execute` stream after its first message: the
    /// connection stays alive and answers PINGs, the operation runs on, but
    /// that stream hears nothing more.
    pub(crate) lose_execute_streams: bool,
    /// The first ByteStream `Read` sends one chunk and then ends with
    /// `UNAVAILABLE`, as a server stopping hard answers a call it has begun,
    /// instead of stalling.
    pub(crate) read_ends_unavailable: bool,
}

struct Run {
    name: String,
    done: watch::Receiver<bool>,
}

#[derive(Default)]
struct FarmState {
    execute_calls: Vec<Instant>,
    wait_calls: Vec<Instant>,
    /// Operations started: an `Execute` while one is running joins it.
    runs: usize,
    current: Option<Run>,
    read_calls: usize,
    write_calls: usize,
    batch_read_calls: usize,
    /// Blobs the farm took in full from a `Write`.
    written: Vec<Vec<u8>>,
    /// Open `Execute` and `WaitExecution` streams.
    watchers: usize,
    /// Whether a running operation was ever left with no open stream: a
    /// server may cancel such an operation.
    left_unwatched: bool,
}

/// Counts one open `Execute` or `WaitExecution` stream for as long as it
/// lives.
struct Watcher {
    farm: Farm,
    done: watch::Receiver<bool>,
}

impl Watcher {
    fn new(farm: &Farm, done: &watch::Receiver<bool>) -> Self {
        farm.state().watchers += 1;
        Self {
            farm: farm.clone(),
            done: done.clone(),
        }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let finished = *self.done.borrow();
        let mut state = self.farm.state();
        state.watchers -= 1;
        if state.watchers == 0 && !finished {
            state.left_unwatched = true;
        }
    }
}

/// The stand-in farm: the Execution and ByteStream services.
#[derive(Clone)]
pub(crate) struct Farm {
    config: FarmConfig,
    state: Arc<Mutex<FarmState>>,
    /// The blob `Read` serves.
    blob: Arc<Vec<u8>>,
    /// Notified when the first `Read` or `Write` is in flight and stalled.
    pub(crate) transfer_stalled: Arc<Notify>,
}

/// The size of each `ReadResponse` the farm sends.
const READ_CHUNK: usize = 16;

impl Farm {
    fn state(&self) -> std::sync::MutexGuard<'_, FarmState> {
        self.state.lock().expect("farm state poisoned")
    }

    pub(crate) fn execute_calls(&self) -> Vec<Instant> {
        self.state().execute_calls.clone()
    }

    pub(crate) fn wait_calls(&self) -> Vec<Instant> {
        self.state().wait_calls.clone()
    }

    pub(crate) fn runs(&self) -> usize {
        self.state().runs
    }

    pub(crate) fn read_calls(&self) -> usize {
        self.state().read_calls
    }

    pub(crate) fn write_calls(&self) -> usize {
        self.state().write_calls
    }

    /// `BatchReadBlobs` calls that reached the farm.
    pub(crate) fn batch_read_calls(&self) -> usize {
        self.state().batch_read_calls
    }

    pub(crate) fn written(&self) -> Vec<Vec<u8>> {
        self.state().written.clone()
    }

    /// Whether a running operation was ever left with no open stream.
    pub(crate) fn left_unwatched(&self) -> bool {
        self.state().left_unwatched
    }

    /// Forgets the running operation, as a farm that lost it does: a
    /// `WaitExecution` for it is `NOT_FOUND`, and the next `Execute` runs the
    /// action again.
    pub(crate) fn forget(&self) {
        self.state().current = None;
    }

    /// The running operation, started if there is none.
    fn join_or_start(&self) -> (String, watch::Receiver<bool>) {
        let mut state = self.state();
        if let Some(run) = &state.current {
            return (run.name.clone(), run.done.clone());
        }
        state.runs += 1;
        let name = format!("operations/{}", state.runs);
        let (tx, rx) = watch::channel(false);
        let action = self.config.action;
        tokio::spawn(async move {
            tokio::time::sleep(action).await;
            let _ = tx.send(true);
            // Keep the sender so that receivers keep seeing `true`.
            futures::future::pending::<()>().await;
        });
        state.current = Some(Run {
            name: name.clone(),
            done: rx.clone(),
        });
        (name, rx)
    }

    fn operations(&self, name: String, done: watch::Receiver<bool>) -> OperationStream {
        let progress = self.config.progress;
        let watcher = Watcher::new(self, &done);
        futures::stream::unfold(Some((done, true)), move |state| {
            let name = name.clone();
            async move {
                let (mut done, first) = state?;
                if !first {
                    let finished = async {
                        drop(done.wait_for(|d| *d).await);
                    };
                    match progress {
                        Some(interval) => {
                            tokio::select! {
                                _ = finished => {}
                                _ = tokio::time::sleep(interval) => {}
                            }
                        }
                        None => finished.await,
                    }
                }
                let is_done = *done.borrow();
                let next = if is_done { None } else { Some((done, false)) };
                Some((Ok(operation(&name, is_done)), next))
            }
        })
        .map(move |item| {
            let _counted = &watcher;
            item
        })
        .boxed()
    }
}

type OperationStream = BoxStream<'static, Result<Operation, Status>>;

fn operation(name: &str, done: bool) -> Operation {
    let stage = if done {
        execution_stage::Value::Completed
    } else {
        execution_stage::Value::Executing
    };
    let metadata = ExecuteOperationMetadata {
        stage: stage as i32,
        ..Default::default()
    };
    let result = done.then(|| {
        let response = ExecuteResponse {
            result: Some(ActionResult {
                exit_code: 0,
                execution_metadata: Some(ExecutedActionMetadata::default()),
                ..Default::default()
            }),
            status: Some(re_grpc_proto::google::rpc::Status::default()),
            ..Default::default()
        };
        operation::Result::Response(prost_types::Any {
            type_url: "type.googleapis.com/build.bazel.remote.execution.v2.ExecuteResponse"
                .to_owned(),
            value: response.encode_to_vec(),
        })
    });
    Operation {
        name: name.to_owned(),
        metadata: Some(prost_types::Any {
            type_url:
                "type.googleapis.com/build.bazel.remote.execution.v2.ExecuteOperationMetadata"
                    .to_owned(),
            value: metadata.encode_to_vec(),
        }),
        done,
        result,
    }
}

#[tonic::async_trait]
impl Execution for Farm {
    type ExecuteStream = OperationStream;
    type WaitExecutionStream = OperationStream;

    async fn execute(
        &self,
        _request: tonic::Request<ExecuteRequest>,
    ) -> Result<tonic::Response<Self::ExecuteStream>, Status> {
        self.state().execute_calls.push(Instant::now());
        let (name, done) = self.join_or_start();
        let operations = self.operations(name, done);
        if self.config.lose_execute_streams {
            let lost = operations.take(1).chain(futures::stream::pending()).boxed();
            return Ok(tonic::Response::new(lost));
        }
        Ok(tonic::Response::new(operations))
    }

    async fn wait_execution(
        &self,
        request: tonic::Request<WaitExecutionRequest>,
    ) -> Result<tonic::Response<Self::WaitExecutionStream>, Status> {
        self.state().wait_calls.push(Instant::now());
        match self.config.wait {
            WaitMode::Answer => {}
            WaitMode::Unimplemented => {
                return Err(Status::unimplemented("WaitExecution is not implemented"));
            }
            WaitMode::Unavailable => return Err(Status::unavailable("the farm is draining")),
            WaitMode::Denied => {
                return Err(Status::permission_denied("waiting is not allowed here"));
            }
        }
        let name = request.into_inner().name;
        let run = {
            let state = self.state();
            state
                .current
                .as_ref()
                .filter(|run| run.name == name)
                .map(|run| run.done.clone())
        };
        match run {
            Some(done) => Ok(tonic::Response::new(self.operations(name, done))),
            None => Err(Status::not_found(format!("no operation `{name}`"))),
        }
    }
}

type ReadStream = BoxStream<'static, Result<ReadResponse, Status>>;

#[tonic::async_trait]
impl ByteStream for Farm {
    type ReadStream = ReadStream;

    async fn read(
        &self,
        _request: tonic::Request<ReadRequest>,
    ) -> Result<tonic::Response<Self::ReadStream>, Status> {
        let first = {
            let mut state = self.state();
            state.read_calls += 1;
            state.read_calls == 1
        };
        let chunks: Vec<Result<ReadResponse, Status>> = self
            .blob
            .chunks(READ_CHUNK)
            .map(|data| {
                Ok(ReadResponse {
                    data: data.to_vec(),
                })
            })
            .collect();
        if first && self.config.read_ends_unavailable {
            let stream = futures::stream::iter(chunks.into_iter().take(1))
                .chain(futures::stream::once(async {
                    Err(Status::unavailable("the server is shutting down"))
                }))
                .boxed();
            return Ok(tonic::Response::new(stream));
        }
        if first {
            // The first read sends one chunk and then stalls, so that it is
            // in flight when the test cuts the connection.
            let stalled = self.transfer_stalled.clone();
            let stream = futures::stream::iter(chunks.into_iter().take(1))
                .chain(futures::stream::once(async move {
                    stalled.notify_one();
                    futures::future::pending::<Result<ReadResponse, Status>>().await
                }))
                .boxed();
            return Ok(tonic::Response::new(stream));
        }
        Ok(tonic::Response::new(futures::stream::iter(chunks).boxed()))
    }

    async fn write(
        &self,
        request: tonic::Request<tonic::Streaming<WriteRequest>>,
    ) -> Result<tonic::Response<WriteResponse>, Status> {
        let first = {
            let mut state = self.state();
            state.write_calls += 1;
            state.write_calls == 1
        };
        let mut stream = request.into_inner();
        let mut data = Vec::new();
        while let Some(message) = stream.message().await? {
            data.extend_from_slice(&message.data);
            if first {
                // The first write takes one message and then stalls, so that
                // it is in flight when the test cuts the connection.
                self.transfer_stalled.notify_one();
                futures::future::pending::<()>().await;
            }
            if message.finish_write {
                break;
            }
        }
        let committed_size = data.len() as i64;
        self.state().written.push(data);
        Ok(tonic::Response::new(WriteResponse { committed_size }))
    }

    async fn query_write_status(
        &self,
        _request: tonic::Request<QueryWriteStatusRequest>,
    ) -> Result<tonic::Response<QueryWriteStatusResponse>, Status> {
        Err(Status::unimplemented("QueryWriteStatus is not implemented"))
    }
}

#[tonic::async_trait]
impl ContentAddressableStorage for Farm {
    type GetTreeStream = BoxStream<'static, Result<GetTreeResponse, Status>>;
    type GetChunkMappingStream = BoxStream<'static, Result<GetChunkMappingResponse, Status>>;

    async fn find_missing_blobs(
        &self,
        _request: tonic::Request<FindMissingBlobsRequest>,
    ) -> Result<tonic::Response<FindMissingBlobsResponse>, Status> {
        Err(Status::unimplemented("FindMissingBlobs is not implemented"))
    }

    async fn batch_update_blobs(
        &self,
        _request: tonic::Request<BatchUpdateBlobsRequest>,
    ) -> Result<tonic::Response<BatchUpdateBlobsResponse>, Status> {
        Err(Status::unimplemented("BatchUpdateBlobs is not implemented"))
    }

    /// Answers every digest with the farm's blob.
    async fn batch_read_blobs(
        &self,
        request: tonic::Request<BatchReadBlobsRequest>,
    ) -> Result<tonic::Response<BatchReadBlobsResponse>, Status> {
        self.state().batch_read_calls += 1;
        let responses = request
            .into_inner()
            .digests
            .into_iter()
            .map(|digest| batch_read_blobs_response::Response {
                digest: Some(digest),
                data: self.blob.to_vec(),
                status: Some(re_grpc_proto::google::rpc::Status::default()),
                ..Default::default()
            })
            .collect();
        Ok(tonic::Response::new(BatchReadBlobsResponse { responses }))
    }

    async fn get_tree(
        &self,
        _request: tonic::Request<GetTreeRequest>,
    ) -> Result<tonic::Response<Self::GetTreeStream>, Status> {
        Err(Status::unimplemented("GetTree is not implemented"))
    }

    async fn split_blob(
        &self,
        _request: tonic::Request<SplitBlobRequest>,
    ) -> Result<tonic::Response<SplitBlobResponse>, Status> {
        Err(Status::unimplemented("SplitBlob is not implemented"))
    }

    async fn splice_blob(
        &self,
        _request: tonic::Request<SpliceBlobRequest>,
    ) -> Result<tonic::Response<SpliceBlobResponse>, Status> {
        Err(Status::unimplemented("SpliceBlob is not implemented"))
    }

    async fn get_chunk_mapping(
        &self,
        _request: tonic::Request<GetChunkMappingRequest>,
    ) -> Result<tonic::Response<Self::GetChunkMappingStream>, Status> {
        Err(Status::unimplemented("GetChunkMapping is not implemented"))
    }

    async fn register_chunk_mapping(
        &self,
        _request: tonic::Request<tonic::Streaming<RegisterChunkMappingRequest>>,
    ) -> Result<tonic::Response<RegisterChunkMappingResponse>, Status> {
        Err(Status::unimplemented(
            "RegisterChunkMapping is not implemented",
        ))
    }
}

/// Starts a server instance of the farm: where its new connections go, and
/// what starts its graceful shutdown.
fn serve(farm: &Farm) -> (mpsc::UnboundedSender<DuplexStream>, oneshot::Sender<()>) {
    let (accept, accepted) = mpsc::unbounded_channel::<DuplexStream>();
    let (shutdown, shutdown_requested) = oneshot::channel::<()>();
    // The farm's ends of new connections, as the stream of accepted
    // connections a tonic server serves.
    let incoming = Box::pin(futures::stream::unfold(
        accepted,
        |mut accepted| async move {
            let io = accepted.recv().await?;
            Some((Ok::<_, io::Error>(io), accepted))
        },
    ));
    let router = tonic::transport::Server::builder()
        .add_service(ExecutionServer::new(farm.clone()))
        .add_service(ByteStreamServer::new(farm.clone()))
        .add_service(ContentAddressableStorageServer::new(farm.clone()));
    tokio::spawn(async move {
        drop(
            router
                .serve_with_incoming_shutdown(incoming, async {
                    // A dropped sender stops it too.
                    shutdown_requested.await.unwrap_or(());
                })
                .await,
        );
    });
    (accept, shutdown)
}

/// Starts a stand-in farm and returns the network that reaches it.
pub(crate) fn start(config: FarmConfig, blob: Vec<u8>) -> (Network, Farm) {
    let farm = Farm {
        config,
        state: Arc::new(Mutex::new(FarmState::default())),
        blob: Arc::new(blob),
        transfer_stalled: Arc::new(Notify::new()),
    };
    let (accept, shutdown) = serve(&farm);
    let network = Network {
        state: Arc::new(Mutex::new(NetworkState {
            accept: Some(accept),
            shutdown: Some(shutdown),
            ..Default::default()
        })),
    };
    (network, farm)
}

/// Updates the farm's front end as a rolling update does: a new server
/// instance takes the new connections, and the old one shuts down
/// gracefully, sending GOAWAY on each of its connections and serving the
/// calls already on them to their end. The farm's operations live on.
pub(crate) fn update(network: &Network, farm: &Farm) {
    let (accept, shutdown) = serve(farm);
    let old = {
        let mut state = network.state();
        state.accept = Some(accept);
        state.shutdown.replace(shutdown)
    };
    if let Some(old) = old {
        // The old instance may have stopped already: nothing to shut down.
        let _ = old.send(());
    }
}
