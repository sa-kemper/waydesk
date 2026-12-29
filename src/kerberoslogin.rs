//! The daemon's answer to a Kerberos login (docs/KERBEROS-DESIGN.md, section 4): the patched ironrdp-server has checked the
//! ticket; this maps the principal to an account, checks that the client delegated that account's name, and lets the usual
//! password check decide with the delegated password: PAM in this process (`--auth pam`) or the root helper (`--auth helper`),
//! through the same validator a typed password would meet, so the connection's login state is set the same way.
//!
//! The helper never learns anything it has to take on trust: it checks the password as for any login and only afterwards
//! writes the note that this login came with a ticket.

use std::sync::Arc;
use std::time::Instant;

use ironrdp_server::{CredentialDecision, CredentialValidator, Credentials, KerberosLogin, KerberosLoginHandler};
use tracing::{info, warn};

use crate::auth;
use crate::helperclient::HelperConn;
use crate::kerberos::{self, AccountMapper};
use crate::proto;

/// The gate of one connection.
pub struct KerberosGate {
    mapper: Arc<dyn AccountMapper>,
    /// The password check of this connection (`PamValidator` or `HelperValidator`): it sets the login state the deadline and `start_session` look at.
    inner: Arc<dyn CredentialValidator>,
    /// The helper connection of this client, for the audit note (helper mode only).
    helper: Option<Arc<HelperConn>>,
    /// The client's address, for the log.
    source: String,
}

impl KerberosGate {
    pub fn new(mapper: Arc<dyn AccountMapper>, inner: Arc<dyn CredentialValidator>, helper: Option<Arc<HelperConn>>, source: String) -> Self {
        Self { mapper, inner, helper, source }
    }

    /// A refusal before the password check, answered no earlier than a wrong password would be (`auth::failed_wait`), so that a
    /// principal that maps to nothing cannot be told apart from one with a wrong password by the clock. The principal has not
    /// passed `account_for` yet, so it is logged with `?` (escaped), as names from the wire are everywhere in this repository.
    async fn refuse(&self, login: &KerberosLogin, started: Instant, reason: &'static str) -> CredentialDecision {
        warn!(principal = ?login.principal, source = %self.source, reason, "Kerberos login refused");
        tokio::time::sleep(auth::failed_wait(started.elapsed())).await;
        CredentialDecision::Reject
    }
}

#[async_trait::async_trait]
impl KerberosLoginHandler for KerberosGate {
    /// Blocking work happens inside `inner` (`spawn_blocking`) and in the audit note.
    async fn accepted(&self, login: &KerberosLogin) -> CredentialDecision {
        let started = Instant::now();
        let account = match self.mapper.account_for(&login.principal) {
            Ok(account) => account,
            Err(reason) => return self.refuse(login, started, reason).await,
        };
        if !kerberos::delegated_matches(&login.principal, &login.delegated.username) {
            return self.refuse(login, started, "delegated_mismatch").await;
        }
        if login.delegated.password.is_empty() {
            return self.refuse(login, started, "empty_password").await;
        }
        let credentials = Credentials { username: account.clone(), password: login.delegated.password.clone(), domain: None };
        match self.inner.validate(&credentials).await {
            Ok(CredentialDecision::Accept) => {
                info!(principal = ?login.principal, user = %account, source = %self.source, "login accepted (Kerberos ticket, password checked)");
                if let Some(helper) = self.helper.clone() {
                    let principal = login.principal.clone();
                    match tokio::task::spawn_blocking(move || helper.audit_note(proto::NOTE_LOGIN_KERBEROS, &principal)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => warn!("the Kerberos audit note was not written: {e:#}"),
                        Err(e) => warn!("the Kerberos audit note task failed: {e}"),
                    }
                }
                CredentialDecision::Accept
            }
            Ok(CredentialDecision::Reject) => {
                warn!(principal = ?login.principal, user = %account, source = %self.source, "Kerberos login refused: the delegated password was not accepted");
                CredentialDecision::Reject
            }
            Err(e) => {
                warn!("login check failed: {e:?}");
                CredentialDecision::Reject
            }
        }
    }
}
