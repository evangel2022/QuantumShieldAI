// SPDX-License-Identifier: Apache-2.0
//! Randomness facade.
//!
//! All randomness in QuantumShield comes from a single place so that the source
//! can be audited once. Currently this is the operating system CSPRNG
//! (`getrandom` on Linux/Windows, `arc4random`/`getentropy` elsewhere), reached
//! through [`rand::rngs::SysRng`].
//!
//! APIs in this crate take a `&mut OsCryptoRng` so the RNG source is
//! explicit at every call site and cannot be silently swapped for a predictable
//! one.

use rand::rngs::SysRng;
use rand::TryRng;

use qshield_common::error::{Error, Result};

/// A cryptographically secure random number generator.
///
/// This is the operating system CSPRNG, re-seeded by the kernel as needed.
#[derive(Debug)]
pub struct OsCryptoRng {
    inner: SysRng,
}

impl OsCryptoRng {
    /// Creates an OS-backed CSPRNG.
    #[must_use]
    pub fn new() -> Self {
        Self { inner: SysRng }
    }

    /// Fills `dst` from the OS CSPRNG.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when the OS entropy source fails. Callers
    /// **must not** fall back to a weaker source.
    pub fn fill(&mut self, dst: &mut [u8]) -> Result<()> {
        self.inner
            .try_fill_bytes(dst)
            .map_err(|_| Error::Crypto("operating system CSPRNG failed"))
    }

    /// Returns `n` random bytes.
    ///
    /// # Errors
    /// Propagates [`OsCryptoRng::fill`] failures.
    pub fn bytes(&mut self, n: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; n];
        self.fill(&mut buf)?;
        Ok(buf)
    }

    /// Returns a `u64` from the OS CSPRNG.
    ///
    /// # Errors
    /// Propagates [`OsCryptoRng::fill`] failures.
    pub fn next_u64(&mut self) -> Result<u64> {
        let mut b = [0u8; 8];
        self.fill(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}

impl Default for OsCryptoRng {
    fn default() -> Self {
        Self::new()
    }
}

/// Adapts [`OsCryptoRng`] to the `rand_core` traits that upstream crates take.
///
/// Upstream APIs (e.g. `ml_dsa`'s randomized signing) are generic over
/// `TryCryptoRng`. Rather than expose those trait bounds throughout this crate,
/// we adapt at the single boundary where an upstream API needs an RNG.
pub(crate) struct SrcRng<'a> {
    inner: &'a mut OsCryptoRng,
}

impl<'a> SrcRng<'a> {
    pub(crate) fn new(inner: &'a mut OsCryptoRng) -> Self {
        Self { inner }
    }
}

/// The error type produced by [`SrcRng`]: the OS entropy source failed.
#[derive(Debug)]
pub struct EntropyError;

impl std::fmt::Display for EntropyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("operating system CSPRNG failed")
    }
}

impl std::error::Error for EntropyError {}

impl rand::TryRng for SrcRng<'_> {
    type Error = EntropyError;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.inner.fill(&mut b).map_err(|_| EntropyError)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.inner.fill(&mut b).map_err(|_| EntropyError)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        self.inner.fill(dst).map_err(|_| EntropyError)
    }
}

impl rand::TryCryptoRng for SrcRng<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_rng_produces_distinct_output() {
        let mut rng = OsCryptoRng::new();
        let a = rng.bytes(32).unwrap();
        let b = rng.bytes(32).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b, "two draws from the OS CSPRNG must differ");
        assert!(
            a.iter().any(|byte| *byte != 0),
            "CSPRNG output must not be all zero"
        );
    }

    #[test]
    fn os_rng_supports_u64() {
        let mut rng = OsCryptoRng::new();
        let a = rng.next_u64().unwrap();
        let b = rng.next_u64().unwrap();
        assert_ne!(a, b);
    }
}
