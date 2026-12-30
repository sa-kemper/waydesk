//! CredSSP with Kerberos only, for an embedder that checks the login itself. (waydesk-server patch.)
//!
//! `ironrdp_acceptor::accept_credssp` accepts one pre-loaded account, lets SPNEGO fall back to NTLM and drops the identity
//! the client delegated. This sequence, adapted from ironrdp-acceptor 0.10.0 (src/credssp.rs), accepts whatever principal the
//! ticket names, refuses NTLM (a Linux host has no NT hashes to check it against), keeps the delegated identity
//! (TSPasswordCreds) and hands principal and identity to a [`KerberosLoginHandler`] before the connection goes on.

use std::io;
use std::sync::{Arc, Mutex};

use ironrdp_acceptor::{Acceptor, AcceptorState};
use ironrdp_async::{Framed, FramedRead, FramedWrite, NetworkClient};
use ironrdp_connector::sspi::credssp::{
    CredSspServer, CredentialsProxy, EarlyUserAuthResult, ServerError, ServerMode, ServerState, TsRequest,
};
use ironrdp_connector::sspi::generator::{Generator, GeneratorState};
use ironrdp_connector::sspi::{
    self, AuthIdentity, KerberosServerConfig, NegotiateConfig, NetworkRequest, Secret, Username, UsernameParts,
};
use ironrdp_connector::{
    ConnectorError, ConnectorErrorKind, ConnectorResult, Sequence, ServerName, State as _, Written, custom_err,
    general_err,
};
use ironrdp_core::{WriteBuf, other_err};
use ironrdp_pdu::PduHint;
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_pdu::rdp::client_info::Credentials;
use tracing::{debug, trace, warn};

use crate::server::CredentialDecision;

/// What a Kerberos login over CredSSP established. Not `Clone`: it carries a password and lives for one hook call. (waydesk-server patch.)
#[derive(Debug)]
pub struct KerberosLogin {
    /// The client as its ticket names it, in the form sspi gives: `user@realm` with the realm in lower case for an
    /// NT-PRINCIPAL name, an NT-ENTERPRISE name as written.
    pub principal: String,
    /// The identity the client delegated (TSPasswordCreds): `username` is the account part, `domain` the UPN suffix or
    /// the NetBIOS domain when the client sent one. The `Debug` of `Credentials` hides the password.
    pub delegated: Credentials,
}

/// The embedder's decision on a Kerberos login, taken before the connection sequence continues. (waydesk-server patch.)
#[async_trait::async_trait]
pub trait KerberosLoginHandler: Send + Sync {
    /// Accept or refuse `login`. Blocking work (PAM, a helper process) belongs in `spawn_blocking`.
    async fn accepted(&self, login: &KerberosLogin) -> CredentialDecision;
}

/// Runs CredSSP with Kerberos on `framed`, asks `handler`, and marks the acceptor's CredSSP step done on acceptance.
/// Under HYBRID_EX the client is told the outcome with an Early User Authorization Result PDU. Every error and every
/// refusal is an `Err`; the caller ends the connection. (waydesk-server patch.)
pub(crate) async fn accept_kerberos<S, N>(
    framed: &mut Framed<S>,
    acceptor: &mut Acceptor,
    network_client: &mut N,
    client_computer_name: ServerName,
    public_key: Vec<u8>,
    kerberos: KerberosServerConfig,
    handler: Option<&dyn KerberosLoginHandler>,
) -> ConnectorResult<KerberosLogin>
where
    S: FramedRead + FramedWrite,
    N: NetworkClient,
{
    if !acceptor.should_perform_credssp() {
        return Err(general_err!("Kerberos login requested but the acceptor is not at the CredSSP step"));
    }
    let hybrid_ex = negotiated_hybrid_ex(acceptor);
    let mut buf = WriteBuf::new();

    let outcome = match exchange(framed, network_client, &mut buf, client_computer_name, public_key, kerberos).await {
        Ok(login) => match handler {
            Some(handler) => match handler.accepted(&login).await {
                CredentialDecision::Accept => Ok(login),
                CredentialDecision::Reject => Err(general_err!("Kerberos login refused")),
            },
            None => {
                warn!("Kerberos login with no handler configured: refused");
                Err(general_err!("Kerberos login has no handler"))
            }
        },
        Err(e) => Err(e),
    };

    let mut sent: ConnectorResult<()> = Ok(());
    if hybrid_ex {
        let result = if outcome.is_ok() {
            EarlyUserAuthResult::Success
        } else {
            EarlyUserAuthResult::AccessDenied
        };
        trace!(?result, "HYBRID_EX");
        buf.clear();
        result.to_buffer(&mut buf).map_err(|e| custom_err!("to_buffer", e))?;
        let response = &buf[..result.buffer_len()];
        sent = framed.write_all(response).await.map_err(|e| custom_err!("write all", e));
    }

    // The CredSSP error, when there is one, is the reason worth logging; a client that went away before the
    // `AccessDenied` reached it would otherwise be reported as a failed write.
    let login = outcome?;
    sent?;
    acceptor.mark_credssp_as_done();
    Ok(login)
}

/// Whether the client negotiated HYBRID_EX, read through the public `Sequence`/`State` traits (the field `Acceptor::state`
/// is `pub(crate)`). The trait method is named in full so that no inherent method of `Acceptor` can be picked instead.
fn negotiated_hybrid_ex(acceptor: &Acceptor) -> bool {
    match Sequence::state(acceptor).as_any().downcast_ref::<AcceptorState>() {
        Some(AcceptorState::Credssp { protocol, .. }) => protocol.intersects(SecurityProtocol::HYBRID_EX),
        _ => false,
    }
}

/// The TSRequest exchange, until sspi has the delegated identity or fails.
async fn exchange<S, N>(
    framed: &mut Framed<S>,
    network_client: &mut N,
    buf: &mut WriteBuf,
    client_computer_name: ServerName,
    public_key: Vec<u8>,
    kerberos: KerberosServerConfig,
) -> ConnectorResult<KerberosLogin>
where
    S: FramedRead + FramedWrite,
    N: NetworkClient,
{
    let mut sequence = KerberosSequence::init(client_computer_name, public_key, kerberos)?;

    loop {
        let Some(next_pdu_hint) = sequence.next_pdu_hint()? else {
            break;
        };

        debug!(hint = ?next_pdu_hint, "Wait for PDU");

        let pdu = framed
            .read_by_hint(next_pdu_hint)
            .await
            .map_err(|e| custom_err!("read frame by hint", e))?;

        trace!(length = pdu.len(), "PDU received");

        let Some(ts_request) = sequence.decode_client_message(&pdu)? else {
            break;
        };

        let result = {
            let mut generator = sequence.process_ts_request(ts_request);
            resolve_generator(&mut generator, network_client).await
        }; // drop generator

        buf.clear();
        let written = sequence.handle_process_result(result, buf)?;

        if let Some(response_len) = written.size() {
            let response = &buf[..response_len];
            trace!(response_len, "Send response");
            framed
                .write_all(response)
                .await
                .map_err(|e| custom_err!("write all", e))?;
        }
    }

    sequence.finished()
}

#[derive(Debug)]
enum CredsspState {
    Ongoing,
    /// sspi decrypted the TSCredentials: the identity the client delegated.
    Finished(AuthIdentity),
    ServerError(sspi::Error),
}

#[derive(Clone, Copy, Debug)]
struct CredsspTsRequestHint;

const CREDSSP_TS_REQUEST_HINT: CredsspTsRequestHint = CredsspTsRequestHint;

impl PduHint for CredsspTsRequestHint {
    fn find_size(&self, bytes: &[u8]) -> ironrdp_core::DecodeResult<Option<(bool, usize)>> {
        match TsRequest::read_length(bytes) {
            Ok(length) => Ok(Some((true, length))),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(other_err!("CredsspTsRequestHint", source: e)),
        }
    }
}

type CredsspProcessGenerator<'a> =
    Generator<'a, NetworkRequest, sspi::Result<Vec<u8>>, Result<ServerState, ServerError>>;

/// The proxy sspi asks for "the password of this user" once the ticket is accepted: it takes any name, remembers it and
/// answers with an empty placeholder, which Kerberos never uses to verify anything (an empty answer would be an error).
#[derive(Debug)]
struct AnyPrincipal {
    seen: Arc<Mutex<Option<Username>>>,
}

impl CredentialsProxy for AnyPrincipal {
    type AuthenticationData = AuthIdentity;

    fn auth_data_by_user(&mut self, username: &Username) -> io::Result<Self::AuthenticationData> {
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(username.clone());
        Ok(AuthIdentity {
            username: username.clone(),
            password: Secret::new(String::new()),
        })
    }

    fn auth_data(&mut self) -> io::Result<Vec<Self::AuthenticationData>> {
        // Nothing is known before the ticket. `Negotiate::new_server` only stores this list; it is consulted in the
        // mechListMIC round, which every real client's mechanism order forces and which the patched sspi lets through
        // with an empty list for Kerberos (patches/sspi.diff; docs/KERBEROS-DESIGN.md, section 11).
        Ok(Vec::new())
    }
}

async fn resolve_generator(
    generator: &mut CredsspProcessGenerator<'_>,
    network_client: &mut impl NetworkClient,
) -> Result<ServerState, ServerError> {
    let mut state = generator.start();

    loop {
        match state {
            GeneratorState::Suspended(request) => {
                let response = network_client.send(&request).await.map_err(|err| ServerError {
                    ts_request: None,
                    error: sspi::Error::new(sspi::ErrorKind::InternalError, err),
                })?;
                state = generator.resume(Ok(response));
            }
            GeneratorState::Completed(client_state) => break client_state,
        }
    }
}

#[derive(Debug)]
struct KerberosSequence {
    server: CredSspServer<AnyPrincipal>,
    state: CredsspState,
    seen: Arc<Mutex<Option<Username>>>,
}

impl KerberosSequence {
    fn init(client_computer_name: ServerName, public_key: Vec<u8>, kerberos: KerberosServerConfig) -> ConnectorResult<Self> {
        let client_computer_name = client_computer_name.into_inner();
        let seen = Arc::new(Mutex::new(None));
        let proxy = AnyPrincipal { seen: Arc::clone(&seen) };
        // "kerberos,!ntlm": Kerberos is the only mechanism sspi will select; NTLM and PKU2U are refused.
        let mode = ServerMode::Negotiate(NegotiateConfig::new(
            Box::new(kerberos),
            Some("kerberos,!ntlm".to_owned()),
            client_computer_name,
        ));
        let server = CredSspServer::new(public_key, proxy, mode)
            .map_err(|e| ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e)))?;
        Ok(Self {
            server,
            state: CredsspState::Ongoing,
            seen,
        })
    }

    fn next_pdu_hint(&self) -> ConnectorResult<Option<&dyn PduHint>> {
        match &self.state {
            CredsspState::Ongoing => Ok(Some(&CREDSSP_TS_REQUEST_HINT)),
            CredsspState::Finished(_) => Ok(None),
            CredsspState::ServerError(err) => Err(custom_err!("Credssp server error", err.clone())),
        }
    }

    fn decode_client_message(&mut self, input: &[u8]) -> ConnectorResult<Option<TsRequest>> {
        match self.state {
            CredsspState::Ongoing => {
                let message = TsRequest::from_buffer(input).map_err(|e| custom_err!("TsRequest", e))?;
                debug!(?message, "Received");
                Ok(Some(message))
            }
            _ => Err(general_err!(
                "attempted to feed client request to CredSSP sequence in an unexpected state"
            )),
        }
    }

    fn process_ts_request(&mut self, request: TsRequest) -> CredsspProcessGenerator<'_> {
        self.server.process(request)
    }

    fn handle_process_result(
        &mut self,
        result: Result<ServerState, ServerError>,
        output: &mut WriteBuf,
    ) -> ConnectorResult<Written> {
        let (ts_request, next_state) = match result {
            Ok(ServerState::ReplyNeeded(ts_request)) => (Some(ts_request), CredsspState::Ongoing),
            Ok(ServerState::Finished(identity)) => (None, CredsspState::Finished(identity)),
            Err(err) => {
                if err.error.error_type == sspi::ErrorKind::NoCredentials {
                    // Our mechanism is never the client's first choice (FreeRDP 3 lists Kerberos user-to-user first,
                    // Windows NEGOEX), so sspi takes the mechListMIC round and verifies the MIC with the ticket's
                    // session key; the patched sspi (patches/sspi.diff) lets that round through without a stored
                    // identity. This error therefore means the build has an unpatched sspi, not that any password was
                    // wrong (docs/KERBEROS-DESIGN.md, section 11).
                    warn!(
                        "CredSSP: sspi found no stored identity in the mechListMIC round; is the patched sspi (patches/sspi.diff) in the build?"
                    );
                }
                (
                    err.ts_request.map(|ts_request| *ts_request),
                    CredsspState::ServerError(err.error),
                )
            }
        };

        self.state = next_state;
        if let Some(ts_request) = ts_request {
            debug!(?ts_request, "Send");
            let length = usize::from(ts_request.buffer_len());
            let unfilled_buffer = output.unfilled_to(length);

            ts_request
                .encode_ts_request(unfilled_buffer)
                .map_err(|e| custom_err!("TsRequest", e))?;

            output.advance(length);

            Ok(Written::from_size(length)?)
        } else {
            Ok(Written::Nothing)
        }
    }

    /// The login once the exchange is over: the principal the ticket named and the identity the client delegated.
    fn finished(self) -> ConnectorResult<KerberosLogin> {
        let CredsspState::Finished(identity) = self.state else {
            return Err(general_err!("CredSSP ended without a delegated identity"));
        };
        let principal = self
            .seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| general_err!("CredSSP finished without a Kerberos principal"))?;
        Ok(KerberosLogin {
            principal: principal.inner().to_owned(),
            delegated: delegated_credentials(identity),
        })
    }
}

/// The delegated identity as the server's `Credentials`: account part, and the suffix or domain when the client sent one.
fn delegated_credentials(identity: AuthIdentity) -> Credentials {
    let (username, domain) = match identity.username.parts() {
        UsernameParts::UserPrincipalName(parts) => (parts.account_name().to_owned(), Some(parts.suffix().to_owned())),
        UsernameParts::DownLevelLogonName(parts) => {
            (parts.account_name().to_owned(), parts.netbios_domain().map(str::to_owned))
        }
    };
    let password: &String = identity.password.as_ref();
    Credentials {
        username,
        password: password.clone(),
        domain,
    }
}
