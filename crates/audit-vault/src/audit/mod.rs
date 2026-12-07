// SPDX-License-Identifier: Apache-2.0
//! Audit subsystem: chain foundation (Batch 6a).
//!
//! Contains `canonical`, `chain` and `verify`. It deliberately does **not**
//! contain `signing` — that module belongs to Batch 6b.

pub mod canonical;
pub mod chain;
pub mod independent;
pub mod keyrepo;
pub mod keystore;
pub mod signing;
pub mod verify;
