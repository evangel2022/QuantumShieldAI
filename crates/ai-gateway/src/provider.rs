// SPDX-License-Identifier: Apache-2.0
//! Provider abstraction.
//!
//! The gateway never talks to a real provider in tests. [`StubProvider`] models
//! the wire contract and records every invocation so tests can assert that a
//! denied request **never reached the provider**.

use serde::{Deserialize, Serialize};

use crate::error::GatewayError;

/// A provider completion request (already authorized).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionRequest {
    /// Model identifier.
    pub model: String,
    /// Prompt text.
    pub prompt: String,
    /// Requested completion tokens.
    pub max_tokens: u32,
}

/// A provider completion response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionResponse {
    /// Model that produced the completion.
    pub model: String,
    /// Completion text.
    pub text: String,
}

/// A model provider.
pub trait Provider: Send + Sync + std::fmt::Debug {
    /// Provider identifier, e.g. `stub`.
    fn name(&self) -> &str;

    /// Performs a completion.
    ///
    /// # Errors
    /// Returns [`GatewayError::ProviderFailed`] on provider-side failure.
    fn complete(&self, request: &CompletionRequest) -> Result<CompletionResponse, GatewayError>;
}

/// A deterministic in-process provider used for testing.
///
/// It records the number of invocations and the last request, so a test can prove
/// that a denied request produced **zero** provider calls.
#[derive(Debug, Default)]
pub struct StubProvider {
    calls: std::sync::atomic::AtomicUsize,
    last: std::sync::Mutex<Option<CompletionRequest>>,
    fail: std::sync::atomic::AtomicBool,
}

impl StubProvider {
    /// Creates a healthy stub.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a stub that always fails, for error-path tests.
    #[must_use]
    pub fn failing() -> Self {
        let s = Self::default();
        s.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        s
    }

    /// Number of times the provider was invoked.
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The last request received, if any.
    #[must_use]
    pub fn last_request(&self) -> Option<CompletionRequest> {
        self.last.lock().ok().and_then(|g| g.clone())
    }
}

impl Provider for StubProvider {
    fn name(&self) -> &str {
        "stub"
    }

    fn complete(&self, request: &CompletionRequest) -> Result<CompletionResponse, GatewayError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut guard) = self.last.lock() {
            *guard = Some(request.clone());
        }
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(GatewayError::ProviderFailed);
        }
        Ok(CompletionResponse {
            model: request.model.clone(),
            text: format!("stub-completion({} chars)", request.prompt.len()),
        })
    }
}
