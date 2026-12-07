// SPDX-License-Identifier: Apache-2.0
//! Least-privilege role model (taskbook §3.1).
//!
//! Three roles, deliberately separated:
//!
//! | Role | LOGIN | Purpose |
//! |---|---|---|
//! | `qshield_owner` | NO | Owns the schema and every object. Never connected to. |
//! | `qshield_migrator` | YES | Applies migrations only. Member of `qshield_owner`. |
//! | `qshield_app` | YES | Runtime role. No DDL, not a member of the other two. |
//!
//! The runtime must connect as [`APP_ROLE`] and must **never** be a superuser.

/// NOLOGIN role that owns the schema and all objects.
pub const OWNER_ROLE: &str = "qshield_owner";

/// Migration role. Applies DDL, never runs at daemon runtime.
pub const MIGRATOR_ROLE: &str = "qshield_migrator";

/// Runtime application role. Least privilege, no DDL.
pub const APP_ROLE: &str = "qshield_app";

/// Message returned when a superuser connection is refused.
pub const SUPERUSER_FORBIDDEN_MESSAGE: &str =
    "refusing to run against a PostgreSQL superuser; the daemon must connect as qshield_app";

/// A named privilege fact used by the least-privilege tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolePrivilege {
    /// `rolsuper` — must be false for every QShield role.
    NotSuperuser,
    /// `rolcreaterole` — must be false for every QShield role.
    NotCreateRole,
    /// `rolcreatedb` — must be false for every QShield role.
    NotCreateDb,
    /// `rolcanlogin` — true only for migrator and app.
    LoginPolicy,
    /// `rolbypassrls` — must be false for every QShield role.
    NotBypassRls,
}

impl RolePrivilege {
    /// Stable test identifier, e.g. `R1`.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            RolePrivilege::NotSuperuser => "R1",
            RolePrivilege::NotCreateRole => "R2",
            RolePrivilege::NotCreateDb => "R3",
            RolePrivilege::LoginPolicy => "R4",
            RolePrivilege::NotBypassRls => "R5",
        }
    }

    /// Human-readable description used in failure messages.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            RolePrivilege::NotSuperuser => "role must not be superuser",
            RolePrivilege::NotCreateRole => "role must not have CREATEROLE",
            RolePrivilege::NotCreateDb => "role must not have CREATEDB",
            RolePrivilege::LoginPolicy => "only migrator and app may LOGIN",
            RolePrivilege::NotBypassRls => "role must not have BYPASSRLS",
        }
    }
}

/// Returns true when `name` is one of the three managed QShield roles.
#[must_use]
pub fn is_managed_role(name: &str) -> bool {
    matches!(name, OWNER_ROLE | MIGRATOR_ROLE | APP_ROLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_roles_are_recognised() {
        assert!(is_managed_role(OWNER_ROLE));
        assert!(is_managed_role(MIGRATOR_ROLE));
        assert!(is_managed_role(APP_ROLE));
        assert!(!is_managed_role("postgres"));
        assert!(!is_managed_role("qshield_owner "));
    }

    #[test]
    fn role_names_are_distinct_and_lowercase() {
        assert_ne!(OWNER_ROLE, MIGRATOR_ROLE);
        assert_ne!(MIGRATOR_ROLE, APP_ROLE);
        assert_ne!(OWNER_ROLE, APP_ROLE);
        for r in [OWNER_ROLE, MIGRATOR_ROLE, APP_ROLE] {
            assert_eq!(r, r.to_lowercase().as_str());
        }
    }

    #[test]
    fn privilege_ids_are_unique() {
        let mut ids = vec![
            RolePrivilege::NotSuperuser.id(),
            RolePrivilege::NotCreateRole.id(),
            RolePrivilege::NotCreateDb.id(),
            RolePrivilege::LoginPolicy.id(),
            RolePrivilege::NotBypassRls.id(),
        ];
        let total = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), total);
    }

    #[test]
    fn superuser_message_does_not_contain_a_dsn() {
        assert!(!SUPERUSER_FORBIDDEN_MESSAGE.contains("postgres://"));
        assert!(!SUPERUSER_FORBIDDEN_MESSAGE.contains("password"));
    }
}
