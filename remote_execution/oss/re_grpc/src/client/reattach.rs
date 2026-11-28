/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is dual-licensed under either the MIT license found in the
 * LICENSE-MIT file in the root directory of this source tree or the Apache
 * License, Version 2.0 found in the LICENSE-APACHE file in the root directory
 * of this source tree. You may select, at your option, one of the
 * above-listed licenses.
 */

//! Keeps following a remote execution when the stream that reports on it is
//! lost.
//!
//! An `Execute` stream can end in a transport error (an HTTP/2 keepalive ran
//! out on a connection that died silently), or simply go quiet: a connection
//! whose path died without a FIN or RST looks open until its keepalive runs
//! out, and a server can stop feeding one stream while the connection lives,
//! which no keepalive can see. In both cases the operation may well be
//! running still. Rather than fail the action, [`OperationWatch`] re-attaches
//! to the operation with `WaitExecution`, which the Remote Execution API
//! answers at once with the operation's current state, so the action is not
//! run again. Only when the server does not know the operation (any more), or
//! has no `WaitExecution`, is the `Execute` sent again: a server merges it
//! onto a running identical action or answers it from its action cache.

use std::time::Duration;

use dupe::Dupe;
use futures::StreamExt;
use futures::stream::BoxStream;
use re_grpc_proto::build::bazel::remote::execution::v2::ExecuteRequest as GExecuteRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::WaitExecutionRequest;
use re_grpc_proto::build::bazel::remote::execution::v2::execution_client::ExecutionClient;
use re_grpc_proto::google::longrunning::Operation;
use tokio::time::Instant;
use tonic::codegen::InterceptedService;
use tonic::metadata::MetadataMap;

use super::InjectHeadersInterceptor;
use super::MAX_UNSENT_RESENDS;
use super::is_retryable;
use super::is_unsent;
use crate::error::REClientError;
use crate::error::TCode;
use crate::error::TCodeReasonGroup;
use crate::pool::ChannelId;
use crate::pool::ChannelPool;
use crate::pool::PooledChannel;

/// How the client follows an execution whose stream is lost. Set under
/// `[buck2_re_client]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReattachPolicy {
    /// How long a stream may go without a message before the client takes it
    /// for lost and re-attaches (`execute_progress_timeout_secs`). `None`
    /// waits as long as the stream stays open.
    pub(crate) progress_timeout: Option<Duration>,
    /// How many re-attach attempts may fail in a row before the client gives
    /// up (`execute_reattach_attempts`); 0 gives up at the first loss.
    pub(crate) attempts: u32,
    /// How long the client keeps trying to re-attach, counted from the last
    /// message it heard (`execute_reattach_timeout_secs`).
    pub(crate) timeout: Duration,
}

impl Default for ReattachPolicy {
    fn default() -> Self {
        Self {
            progress_timeout: Some(Duration::from_secs(Self::DEFAULT_PROGRESS_TIMEOUT_SECS)),
            attempts: Self::DEFAULT_ATTEMPTS,
            timeout: Duration::from_secs(Self::DEFAULT_TIMEOUT_SECS),
        }
    }
}

impl ReattachPolicy {
    /// Twice the 30 s at which servers commonly send each open stream its
    /// operation again, and longer than an HTTP/2 keepalive PING and its
    /// answer with buck2's defaults (30 s and 10 s).
    pub(crate) const DEFAULT_PROGRESS_TIMEOUT_SECS: u64 = 60;
    pub(crate) const DEFAULT_ATTEMPTS: u32 = 10;
    pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 300;

    /// The policy for the given `[buck2_re_client]` values; a progress timeout
    /// of 0 turns the progress bound off.
    pub(crate) fn from_config(
        progress_timeout_secs: Option<u64>,
        attempts: Option<u32>,
        timeout_secs: Option<u64>,
    ) -> Self {
        let progress_timeout_secs =
            progress_timeout_secs.unwrap_or(Self::DEFAULT_PROGRESS_TIMEOUT_SECS);
        Self {
            progress_timeout: (progress_timeout_secs != 0)
                .then(|| Duration::from_secs(progress_timeout_secs)),
            attempts: attempts.unwrap_or(Self::DEFAULT_ATTEMPTS),
            timeout: Duration::from_secs(timeout_secs.unwrap_or(Self::DEFAULT_TIMEOUT_SECS)),
        }
    }
}

/// The longest pause between two re-attach attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(10);

pub(crate) type OperationStream = BoxStream<'static, Result<Operation, tonic::Status>>;

/// A stream of an operation's updates, and the pool channel it came on.
pub(crate) struct Attached {
    stream: OperationStream,
    channel: ChannelId,
}

/// How to (re)attach to an operation.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Attach {
    /// Send the `Execute` request (again).
    Execute,
    /// `WaitExecution` on the named operation.
    Wait(String),
}

/// What the client needs to open `Execute` and `WaitExecution` streams for
/// one action.
pub(crate) struct ExecutionCalls {
    pub(crate) pool: std::sync::Arc<ChannelPool>,
    pub(crate) address: String,
    pub(crate) interceptor: InjectHeadersInterceptor,
    pub(crate) headers: MetadataMap,
    pub(crate) request: GExecuteRequest,
}

impl ExecutionCalls {
    /// Sends the `Execute` request.
    pub(crate) async fn execute(&self) -> anyhow::Result<Attached> {
        self.attach(&Attach::Execute).await
    }

    async fn attach(&self, attach: &Attach) -> anyhow::Result<Attached> {
        let channel = self.pool.get(&self.address).await?;
        self.attach_on(channel, attach).await
    }

    /// Attaches on `channel`, and sends a request that was never sent (see
    /// `is_unsent`) again at once on the pool's next channel.
    async fn attach_on(
        &self,
        mut channel: PooledChannel,
        attach: &Attach,
    ) -> anyhow::Result<Attached> {
        let mut unsent = 0;
        loop {
            match self.attach_once(channel, attach).await {
                Err(e) if is_unsent(&e) && unsent < MAX_UNSENT_RESENDS => {
                    unsent += 1;
                    channel = self.pool.get(&self.address).await?;
                }
                result => return result,
            }
        }
    }

    async fn attach_once(
        &self,
        channel: PooledChannel,
        attach: &Attach,
    ) -> anyhow::Result<Attached> {
        let id = channel.id();
        let mut client =
            ExecutionClient::new(InterceptedService::new(channel, self.interceptor.dupe()));
        let stream = match attach {
            Attach::Execute => {
                client
                    .execute(tonic::Request::from_parts(
                        self.headers.clone(),
                        Default::default(),
                        self.request.clone(),
                    ))
                    .await?
            }
            Attach::Wait(name) => {
                client
                    .wait_execution(tonic::Request::from_parts(
                        self.headers.clone(),
                        Default::default(),
                        WaitExecutionRequest { name: name.clone() },
                    ))
                    .await?
            }
        };
        Ok(Attached {
            stream: stream.into_inner().boxed(),
            channel: id,
        })
    }
}

/// What one wait on the operation came to.
enum Step {
    /// The next message.
    Message(Operation),
    /// The stream ended.
    End,
    /// The stream, or an attempt to re-attach, was lost: try again.
    Lost(anyhow::Error),
    /// Try again at once: nothing was lost.
    Again,
    /// An error that re-attaching cannot help.
    Fatal(anyhow::Error),
}

/// Follows one operation through its `Execute` stream and, when that is lost,
/// through the streams that re-attach to it.
pub(crate) struct OperationWatch {
    calls: ExecutionCalls,
    policy: ReattachPolicy,
    /// The action, for the error when the client gives up.
    action: String,
    stream: Option<Attached>,
    /// The operation's name, once a message gave it.
    name: Option<String>,
    /// Cleared when the server answers `WaitExecution` with `UNIMPLEMENTED`.
    wait_supported: bool,
    /// When the client last heard from the operation.
    last_heard: Instant,
    /// Losses since the client last heard from the operation.
    losses: u32,
    /// Attempts to re-attach that failed since the client last heard from
    /// the operation.
    failed_attempts: u32,
    /// The error of the last loss, for the error when the client gives up.
    last_error: Option<String>,
}

impl OperationWatch {
    pub(crate) fn new(
        calls: ExecutionCalls,
        policy: ReattachPolicy,
        action: String,
        attached: Attached,
    ) -> Self {
        Self {
            calls,
            policy,
            action,
            stream: Some(attached),
            name: None,
            wait_supported: true,
            last_heard: Instant::now(),
            losses: 0,
            failed_attempts: 0,
            last_error: None,
        }
    }

    /// The operation's next message, or `None` when its stream ended.
    pub(crate) async fn next(&mut self) -> anyhow::Result<Option<Operation>> {
        loop {
            let step = match self.stream.take() {
                Some(attached) => self.watch(attached).await,
                None => self.reattach().await,
            };
            match step {
                Step::Message(operation) => {
                    if !operation.name.is_empty() {
                        self.name = Some(operation.name.clone());
                    }
                    self.last_heard = Instant::now();
                    self.losses = 0;
                    self.failed_attempts = 0;
                    return Ok(Some(operation));
                }
                Step::End => return Ok(None),
                Step::Again => {}
                Step::Lost(e) => self.lost(e).await?,
                Step::Fatal(e) => return Err(e),
            }
        }
    }

    /// The next item of a stream that has been live so far.
    async fn watch(&mut self, mut attached: Attached) -> Step {
        let Some(progress_timeout) = self.policy.progress_timeout else {
            let item = attached.stream.next().await;
            return self.on_item(item, attached);
        };
        match tokio::time::timeout(progress_timeout, attached.stream.next()).await {
            Ok(item) => self.on_item(item, attached),
            Err(_) => self.probe(attached).await,
        }
    }

    fn on_item(
        &mut self,
        item: Option<Result<Operation, tonic::Status>>,
        attached: Attached,
    ) -> Step {
        match item {
            Some(Ok(operation)) => {
                self.stream = Some(attached);
                Step::Message(operation)
            }
            Some(Err(status)) => {
                let e = anyhow::Error::from(status);
                if is_retryable(&e) {
                    Step::Lost(e)
                } else {
                    Step::Fatal(e)
                }
            }
            None => Step::End,
        }
    }

    /// The stream has been silent for the progress timeout. Re-attach on the
    /// side, and keep the silent stream until a new one gives a message: the
    /// stream may only be slow, and a server that cancels an operation whose
    /// last stream closed would cancel this one.
    async fn probe(&mut self, mut attached: Attached) -> Step {
        let name = if self.wait_supported {
            self.name.clone()
        } else {
            None
        };
        let (attach, bound) = match (name, self.attempt_bound()) {
            (Some(name), Some(bound)) => (Attach::Wait(name), bound),
            // Without a name, or without WaitExecution, there is no way to
            // re-attach on the side: wait on.
            (None, Some(_)) => {
                let item = attached.stream.next().await;
                return self.on_item(item, attached);
            }
            (_, None) => return Step::Fatal(self.give_up()),
        };
        // Borrows `calls` only: the watch itself is not `Sync`.
        let calls = &self.calls;
        let probe = async {
            let mut probe = calls.attach(&attach).await?;
            let first = probe.stream.next().await;
            anyhow::Ok((first, probe))
        };
        enum Race {
            Old(Option<Result<Operation, tonic::Status>>),
            New(
                Result<
                    anyhow::Result<(Option<Result<Operation, tonic::Status>>, Attached)>,
                    tokio::time::error::Elapsed,
                >,
            ),
        }
        let race = tokio::select! {
            item = attached.stream.next() => Race::Old(item),
            result = tokio::time::timeout(bound, probe) => Race::New(result),
        };
        match race {
            // The old stream was only slow.
            Race::Old(item) => self.on_item(item, attached),
            Race::New(Ok(Ok((Some(Ok(operation)), probe)))) => {
                self.stream = Some(probe);
                Step::Message(operation)
            }
            Race::New(Ok(Ok((Some(Err(status)), _)))) => {
                self.failed_attach(&attach, anyhow::Error::from(status), Some(attached))
            }
            Race::New(Ok(Ok((None, _)))) => {
                self.failed_attempts += 1;
                Step::Lost(anyhow::anyhow!(
                    "the stream re-attached to the operation ended at once"
                ))
            }
            Race::New(Ok(Err(e))) => self.failed_attach(&attach, e, Some(attached)),
            Race::New(Err(_)) => {
                self.failed_attempts += 1;
                // Both are silent: the connection is likely dead and not
                // closed yet. Make the next attempt on a new one.
                self.calls
                    .pool
                    .replace(&self.calls.address, attached.channel)
                    .await;
                Step::Lost(silent(bound))
            }
        }
    }

    /// Re-attaches with no stream left to wait on.
    async fn reattach(&mut self) -> Step {
        let Some(bound) = self.attempt_bound() else {
            return Step::Fatal(self.give_up());
        };
        let attach = match &self.name {
            Some(name) if self.wait_supported => Attach::Wait(name.clone()),
            _ => Attach::Execute,
        };
        let channel = match self.calls.pool.get(&self.calls.address).await {
            Ok(channel) => channel,
            Err(e) => return self.failed_attach(&attach, e, None),
        };
        let id = channel.id();
        let calls = &self.calls;
        let attempt = async {
            let mut attached = calls.attach_on(channel, &attach).await?;
            let first = attached.stream.next().await;
            anyhow::Ok((first, attached))
        };
        // Bounded even with the progress bound off: by what is left of the
        // total bound.
        let result = tokio::time::timeout(bound, attempt).await;
        match result {
            Ok(Ok((Some(Ok(operation)), attached))) => {
                self.stream = Some(attached);
                Step::Message(operation)
            }
            Ok(Ok((Some(Err(status)), _))) => {
                self.failed_attach(&attach, anyhow::Error::from(status), None)
            }
            Ok(Ok((None, _))) => {
                self.failed_attempts += 1;
                Step::Lost(anyhow::anyhow!(
                    "the stream re-attached to the operation ended at once"
                ))
            }
            Ok(Err(e)) => self.failed_attach(&attach, e, None),
            Err(_) => {
                // Silent: its connection is likely dead and not closed yet.
                // Make the next attempt on a new one.
                self.failed_attempts += 1;
                self.calls.pool.replace(&self.calls.address, id).await;
                Step::Lost(silent(bound))
            }
        }
    }

    /// An attempt to re-attach failed with `e`; `old` is the silent stream
    /// still held, if any.
    fn failed_attach(&mut self, attach: &Attach, e: anyhow::Error, old: Option<Attached>) -> Step {
        let code = e
            .chain()
            .find_map(|cause| cause.downcast_ref::<tonic::Status>())
            .map(|status| status.code());
        match (attach, code) {
            // The server does not know the operation (any more): it is not
            // running, so sending the action again cannot run it twice.
            (Attach::Wait(_), Some(tonic::Code::NotFound)) => {
                self.name = None;
                Step::Again
            }
            // No WaitExecution: from now on re-attach with Execute, and keep
            // waiting on a stream that is only silent.
            (Attach::Wait(_), Some(tonic::Code::Unimplemented)) => {
                self.wait_supported = false;
                self.stream = old;
                Step::Again
            }
            _ if is_retryable(&e) => {
                self.failed_attempts += 1;
                self.stream = old;
                Step::Lost(e)
            }
            _ => Step::Fatal(e),
        }
    }

    /// How long the next attempt to re-attach may take: the progress timeout,
    /// cut to what is left of the total bound. `None` when nothing is left.
    fn attempt_bound(&self) -> Option<Duration> {
        let left = self.policy.timeout.checked_sub(self.last_heard.elapsed())?;
        if left.is_zero() {
            return None;
        }
        Some(match self.policy.progress_timeout {
            Some(progress_timeout) => progress_timeout.min(left),
            None => left,
        })
    }

    /// The operation's stream, or the last attempt to re-attach, was lost
    /// with `e`. Gives up when the bounds are spent, or waits before the next
    /// attempt.
    async fn lost(&mut self, e: anyhow::Error) -> anyhow::Result<()> {
        self.losses += 1;
        self.last_error = Some(format!("{e:#}"));
        if self.failed_attempts >= self.policy.attempts {
            return Err(self.give_up());
        }
        let Some(left) = self.attempt_bound() else {
            return Err(self.give_up());
        };
        let backoff = Duration::from_secs(1 << (self.losses - 1).min(4))
            .min(MAX_BACKOFF)
            .min(left);
        tracing::warn!(
            "Lost the stream of remote execution of `{}` ({} s since the last message); \
             re-attaching in {:?} (attempt {}/{}): {:#}",
            self.action,
            self.last_heard.elapsed().as_secs(),
            backoff,
            self.losses,
            self.policy.attempts,
            e
        );
        tokio::time::sleep(backoff).await;
        Ok(())
    }

    /// The one-line error the action fails with when the bounds are spent.
    fn give_up(&self) -> anyhow::Error {
        let silent_secs = self.last_heard.elapsed().as_secs();
        let message = format!(
            "Lost the remote execution of `{}` on `{}`: nothing heard for {} s, and {} attempts \
             to re-attach failed; last error: {}",
            self.action,
            self.calls.address,
            silent_secs,
            self.failed_attempts,
            self.last_error
                .as_deref()
                .unwrap_or("the stream was silent"),
        );
        REClientError {
            code: TCode::UNAVAILABLE,
            message,
            group: TCodeReasonGroup::RE_CONNECTION,
        }
        .into()
    }
}

/// The error of an attempt that heard nothing within its bound.
fn silent(bound: Duration) -> anyhow::Error {
    anyhow::anyhow!("no message for {} s", bound.as_secs())
}
