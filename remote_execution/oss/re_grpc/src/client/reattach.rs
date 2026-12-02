/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is dual-licensed under either the MIT license found in the
 * LICENSE-MIT file in the root directory of this source tree or the Apache
 * License, Version 2.0 found in the LICENSE-APACHE file in the root directory
 * of this source tree. You may select, at your option, one of the
 * above-listed licenses.
 */

//! How long the client keeps following an execution whose stream is lost.

use std::time::Duration;

use buck2_re_configuration::Buck2OssReConfiguration;

/// How the client follows a named operation whose stream is lost: one that
/// fails with a transport error, or that goes quiet for longer than the
/// progress bound. Set under `[buck2_re_client]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReattachPolicy {
    /// How long a stream may go without a message before the client takes it
    /// for lost and re-attaches (`execute_progress_timeout_secs`). `None`
    /// waits as long as the stream stays open.
    pub(crate) progress_timeout: Option<Duration>,
    /// How many attempts to re-attach may fail in a row before the action
    /// fails (`execute_reattach_attempts`); 0 fails it at the first loss.
    pub(crate) attempts: u32,
    /// How long the client keeps trying to re-attach, counted from the loss
    /// (`execute_reattach_timeout_secs`).
    pub(crate) timeout: Duration,
}

impl Default for ReattachPolicy {
    fn default() -> Self {
        Self::from_config(None, None, None)
    }
}

impl ReattachPolicy {
    /// Twice the 30 s at which servers commonly send each open stream its
    /// operation again, and longer than an HTTP/2 keepalive PING and its
    /// answer with the default keepalive (30 s and 10 s).
    const DEFAULT_PROGRESS_TIMEOUT_SECS: u64 = 60;
    const DEFAULT_ATTEMPTS: u32 = 10;
    const DEFAULT_TIMEOUT_SECS: u64 = 300;

    /// The policy the `execute_*` keys of `[buck2_re_client]` give.
    pub(crate) fn from_re_config(opts: &Buck2OssReConfiguration) -> Self {
        Self::from_config(
            opts.execute_progress_timeout_secs,
            opts.execute_reattach_attempts,
            opts.execute_reattach_timeout_secs,
        )
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reattach_policy_from_config() {
        assert_eq!(
            ReattachPolicy::from_config(None, None, None),
            ReattachPolicy {
                progress_timeout: Some(Duration::from_secs(60)),
                attempts: 10,
                timeout: Duration::from_secs(300),
            }
        );
        assert_eq!(
            ReattachPolicy::default(),
            ReattachPolicy::from_config(None, None, None)
        );
        assert_eq!(
            ReattachPolicy::from_config(Some(0), Some(3), Some(120)),
            ReattachPolicy {
                progress_timeout: None,
                attempts: 3,
                timeout: Duration::from_secs(120),
            }
        );
        assert_eq!(
            ReattachPolicy::from_config(Some(45), None, None).progress_timeout,
            Some(Duration::from_secs(45))
        );
    }

    #[test]
    fn reattach_policy_from_re_config() {
        assert_eq!(
            ReattachPolicy::from_re_config(&Buck2OssReConfiguration::default()),
            ReattachPolicy::default()
        );
        assert_eq!(
            ReattachPolicy::from_re_config(&Buck2OssReConfiguration {
                execute_progress_timeout_secs: Some(45),
                execute_reattach_attempts: Some(3),
                execute_reattach_timeout_secs: Some(120),
                ..Default::default()
            }),
            ReattachPolicy {
                progress_timeout: Some(Duration::from_secs(45)),
                attempts: 3,
                timeout: Duration::from_secs(120),
            }
        );
        assert_eq!(
            ReattachPolicy::from_re_config(&Buck2OssReConfiguration {
                execute_progress_timeout_secs: Some(0),
                ..Default::default()
            })
            .progress_timeout,
            None
        );
    }
}
