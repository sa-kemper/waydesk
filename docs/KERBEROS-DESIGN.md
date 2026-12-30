# waydesk: Kerberos login over NLA (design draft, 2026-12-29)

Status: built on 2026-12-30 (commit cb3a7d4 and the review that followed, section 12), not yet tried against a domain; read against the sources a second time on 2026-12-30 (the critique in the work plan). It answers the question in `docs/KERBEROS-ISSUE.md` and the open item "no NLA" of Verified end to end on 2026-12-30 in the CI lab (contrib/lab-kerberos, GitHub Actions run 52653318314 of the fork sa-kemper/waydesk): a Samba domain, the server with the CI's binary and pam_krb5, FreeRDP 3.15 with a ticket over NLA; the ticket for TERMSRV/waydesk.example.test was accepted on the mechListMIC path, the delegated password passed PAM, the daemon logged the Kerberos login for ana, and the client ended with 0. Not yet tried: Windows (mstsc, the NEGOEX-first list) and a real Active Directory.
decision 009 with the smallest version that is worth having: a domain-joined Windows PC opens the desktop with its Kerberos
ticket, and the root helper still checks a password before it starts a session. Written from the sources of sspi 0.21.3,
ironrdp-acceptor 0.10.0 and ironrdp-connector 0.10.0 (the versions pinned by `Cargo.lock`) and from this repository; where a
statement rests on memory of client behaviour rather than on a source it says so. Nothing in it has been tried against a
domain yet; section 10 says how that is done.

## 1. Goal and non-goals

Goal: with a keytab configured, a client that holds a Kerberos service ticket for this machine (`TERMSRV/host.example.com`)
logs in over NLA (CredSSP) without the login screen, as the Linux account that corresponds to its principal, and the helper
starts the session exactly as it does for a typed password. Without a keytab the daemon behaves exactly as before.

Non-goals (on purpose, for this round): a login with the ticket alone and no password (Remote Credential Guard, Restricted
Admin, local accounts whose password is not the domain one); NTLM; smart card and Windows Hello logons (they delegate no
password); a Kerberos credential cache inside the session (for file shares); the browser stream and the gateway port, which
stay plain TLS because the browser client has no Kerberos; a second RDP port for clients without a ticket (an open question,
section 11).

## 2. How CredSSP with Kerberos works for us

NLA is CredSSP inside the TLS connection. Three steps matter:

1. **SPNEGO.** The client sends a Kerberos AP-REQ wrapped in SPNEGO: a service ticket for the name it asked the domain for
   (`TERMSRV/<server name as typed>`), encrypted with the long-term key of that service, which the domain gave this machine
   when it was joined (the keytab). The server decrypts the ticket with that key, checks that the authenticator was made by
   the same client, that the clocks agree within a few minutes, and that this authenticator was not seen before. Now the
   server knows the client's principal, `ana@EXAMPLE.COM`, and nothing was sent that a password guesser could use.
2. **pubKeyAuth.** The client proves it is talking to the TLS endpoint it validated: it encrypts the server's public key
   (and a nonce) under the Kerberos session key. A man in the middle with another certificate fails here.
3. **TSCredentials.** The client **delegates its credentials**: user, domain and password, encrypted under the session key.
   That is how Windows session hosts log the user on, and it is what lets Waydesk keep its root helper unchanged: the
   delegated password goes down the same path as a typed one.

What the client sends in step 3 depends on how the person logged on to Windows: a password logon gives the password (either
the Windows logon password, when the client's policy allows delegating default credentials to `TERMSRV/*`, or the password
typed once into `mstsc`'s prompt, which is the default without that policy); a smart card or Windows Hello logon gives
`TSSmartCardCreds` or `TSRemoteGuardCreds`, which sspi refuses as unsupported and which this design does not try to use.
So "no password prompt at all" needs the client-side policy "Allow delegating default credentials" (or saved credentials);
without it the person types the password once and `mstsc` sends it with the ticket. Either way nothing is typed on a login
screen drawn by the server.

**Variant A, chosen: Kerberos is the gate, the password is still the lock.** The daemon accepts only a client whose ticket
decrypts with our key and whose principal maps to an account; then it hands the mapped account name and the delegated
password to the existing password check (PAM in the daemon with `--auth pam`, the root helper's `Authenticate` with
`--auth helper`). With sssd or winbind that password is the domain password, so this just works, and the helper never has to
trust an identity claim from the daemon (`docs/THREAT-MODEL.md`: "cannot start a session for an account that did not
authenticate on the same connection"). Kerberos adds a second lock to the same door and gives the person single sign-on.

Facts from the sspi 0.21.3 sources that shape the design:

- IronRDP's own CredSSP sequence (`ironrdp_acceptor::accept_credssp`) accepts only one pre-loaded account, allows NTLM
  next to Kerberos and throws the delegated identity away (`Ok(ServerState::Finished(_id))`). We write our own sequence
  inside the patched `ironrdp-server` (about 200 lines adapted from `ironrdp-acceptor/src/credssp.rs`).
- The principal is visible only through the `CredentialsProxy` that sspi asks for "the password of this user" after the
  mechanism accepted. Our proxy accepts every name, records it and answers with a placeholder (with Kerberos the answer is
  not used to verify anything; an empty answer is an error). The list the proxy gives at construction (`auth_data`) is empty,
  which the patched sspi accepts for Kerberos in the mechListMIC round (section 11).
- `package_list = "kerberos,!ntlm"` makes sspi refuse NTLM in SPNEGO. A raw NTLM token (what `mstsc` sends when it has no
  ticket) fails earlier, as a decoding error. Either way the client is refused.
- The key is chosen by the ticket's service name components, byte for byte; the service realm is not checked; the key
  version is not checked. One key per name: we register the newest AES256 key of every `TERMSRV/...` entry.
- The server side of sspi encrypts with AES256 whatever the ticket says, so the service account must have AES256 enabled
  (Active Directory: `msDS-SupportedEncryptionTypes` includes 0x10) and the keytab must hold the aes256-cts-hmac-sha1-96 key.
  RC4 tickets cannot be decrypted (picky-krb knows only AES128, AES256 and 3DES).
- The replay cache lives inside the per-connection acceptor object and cannot be shared with this version of sspi
  (section 8).
- The acceptance of a plain AP-REQ is local computation: the daemon talks to no KDC and needs no new network access.
- The delegated identity arrives as `user`, `domain` (may be empty) and `password`; Windows sends `ana@example.com` with an
  empty domain for a UPN logon and `EXAMPLE\ana` for a down-level one.

## 3. Components and where each lives

```
 client ──TLS──> patched ironrdp-server: X.224 offers HYBRID|HYBRID_EX, our CredSSP sequence (Kerberos only)
                   │ KerberosLogin { principal, delegated password }   (a hook, like CredentialValidator)
                   ▼
                 src/kerberoslogin.rs  KerberosGate: principal → account (src/kerberos.rs), delegated name must match,
                   │                   then the usual password check with the delegated password
                   ├── --auth helper: HelperConn::authenticate(account, password, source) → root helper, PAM, audit `login`
                   └── --auth pam:    PamPolicy::authenticate(account, password, source)
                 the rest is unchanged: StartSession, the session as the account
```

| Part | File | Does | Never does |
|---|---|---|---|
| CredSSP sequence | `patches/ironrdp-server/src/credssp.rs` | SPNEGO with Kerberos only, records the principal, keeps the delegated identity, answers the Early User Authorization Result for HYBRID_EX, calls the hook | read files, know accounts |
| Security mode | `patches/ironrdp-server/src/server.rs`, `builder.rs` | `RdpServerSecurity::HybridKerberos`, `with_hybrid_kerberos`, `with_kerberos_login_handler`; refuses a connection whose hook did not accept | NTLM |
| Keytab reader | `src/keytab.rs` | parses the MIT keytab format from bytes (pure, unit-tested) | open files, talk to a KDC |
| Kerberos settings and ports | `src/kerberos.rs` | `Settings` from `WAYDESK_KERBEROS_*`; port `ServiceKeys` with adapter `Keytab`; port `AccountMapper` with adapter `RealmAllowlist`; builds sspi's `KerberosServerConfig` | the protocol |
| The gate | `src/kerberoslogin.rs` | the hook's adapter: mapping, the delegated-name rule, the existing password check, the log and audit note | its own password check |
| Daemon | `src/main.rs` | reads the settings, fails fast on a bad keytab, chooses the security per listener (RDP port: Kerberos; gateway port: TLS) | |
| Helper | `src/helper.rs`, `src/proto.rs` | unchanged `Authenticate`; one new audit note code, `login.kerberos`, written only after its own password check on that connection | trust a name from the daemon |

## 4. Connection flow, step by step

1. The client connects to the RDP port. X.224: the server offers `HYBRID | HYBRID_EX`; the acceptor picks HYBRID_EX when the
   client offered it (`mstsc` does), else HYBRID; a client that offers only `SSL` gets `RDP_NEG_FAILURE HYBRID_REQUIRED_BY_SERVER`
   and the connection ends (ironrdp-acceptor `InitiationSendConfirm`).
2. TLS, with the daemon's certificate as today.
3. Our CredSSP sequence runs: TSRequest in, TSRequest out, until sspi says `Finished(delegated identity)`. The proxy has
   recorded the principal in the meantime. Any error (no ticket, NTLM only, wrong key, clock skew, replay within the
   connection, unsupported credential type) ends the sequence; the client is sent the TSRequest with the error code sspi
   chose and, under HYBRID_EX, an Early User Authorization Result of `AccessDenied`; the connection ends.
4. The patched server calls the hook: `KerberosLoginHandler::accepted(&KerberosLogin { principal, delegated })`. The hook
   is `KerberosGate` (`src/kerberoslogin.rs`):
   1. `AccountMapper::account_for(principal)`: realm on the allowlist, account name well formed, lower-cased, realm
      stripped (or kept as `user@realm` with `WAYDESK_KERBEROS_NAMES=qualified`). Refused: `realm_not_allowed`, `bad_principal`.
   2. The delegated name must be the principal's account (section 6). Refused: `delegated_mismatch`. An empty delegated
      password is refused as `empty_password` without asking the helper.
   3. The existing password check with `Credentials { username: account, password: delegated, domain: None }`: in helper mode
      `HelperConn::authenticate`, which makes the helper run PAM, count failures per account and address, write the audit
      line `login` and answer refusals 4 s after they began; in PAM mode `PamPolicy::authenticate`, the same in the daemon.
      The validator that does this is the one the connection would have used for a typed password (`PamValidator` or
      `HelperValidator`), so it sets the same login state (`login` or `authed`), which is what the login deadline and
      `start_session` look at.
   4. Accepted: `info!` with principal, account and source; in helper mode an audit note `login.kerberos` (principal) on
      the same helper connection. Refused: `warn!` with the reason, answered no sooner than 4 s after the hook began
      (a refusal by the mapper would otherwise be faster than a wrong password).
5. `Accept`: under HYBRID_EX the server writes Early User Authorization Result `Success`; CredSSP is marked done; the
   connection continues into the normal sequence (Client Info, capabilities, channels). `Reject`: `AccessDenied` under
   HYBRID_EX, then the connection ends like a refused password.
6. `client_accepted`: on a Kerberos connection the Client Info PDU's user name and password are not looked at: the acceptor
   does not even keep them under NLA (ironrdp-acceptor stores Client Info credentials for plain TLS connections only), so
   `result.credentials` is `None` and no credential validator is set for such a connection (one would refuse "no
   credentials"). A Kerberos connection whose hook did not accept cannot reach this point, and if it did it is refused here
   too (defence in depth, in the patched server).
7. `request_initial_size` starts the session: `HelperConn::start_session` on the connection the helper authenticated, as
   before. The login screen is never shown: it exists for clients that send no password over plain TLS; here the login has
   already happened in CredSSP.

The gateway port keeps `with_tls`: its connections come from the portal with an assertion line and a password or ticket,
and the browser client cannot do Kerberos.

## 5. Configuration

All in `/etc/default/waydesk`, read by the daemon (`waydesk.service` has `EnvironmentFile=-/etc/default/waydesk`); each has a
flag too, which wins when both are given. Nothing is on unless the keytab is named.

- `WAYDESK_KERBEROS_KEYTAB` / `--kerberos-keytab PATH`: the keytab; proposed place `/etc/waydesk/krb5.keytab`, owned
  `root:waydesk`, mode 0640 (the daemon warns at start when others can read it, and does not refuse). Read once at start; a
  file that cannot be read or parsed, or has no usable `TERMSRV` key, stops the daemon with a message that names the path.
  A new key (the machine account's password changed, a `ktadd`) needs an export and a restart. Mind that sssd and adcli renew
  the machine account's password on their own (Active Directory's default is every 30 days) and rewrite `/etc/krb5.keytab`,
  not this copy: after a renewal every ticket fails to decrypt until the keytab is exported again. Either turn the renewal
  off (`ad_maximum_machine_account_password_age = 0` in `sssd.conf`) or export and restart after each one (section 11).
- `WAYDESK_KERBEROS_REALMS` / `--kerberos-realms "EXAMPLE.COM SUB.EXAMPLE.COM"`: the realms whose principals may log in,
  compared case-insensitively. Required when the keytab is set: with no realm nobody logs in, so the daemon refuses to start
  rather than start open or start closed by surprise.
- `WAYDESK_KERBEROS_SPN` / `--kerberos-spn "TERMSRV/desk.example.com TERMSRV/desk"`: only these service names are taken from
  the keytab. Without it every `TERMSRV/...` entry is used (the usual case: the FQDN and the short name).
- `WAYDESK_KERBEROS_NAMES` / `--kerberos-names short|qualified`: `short` (default) maps `ana@EXAMPLE.COM` to `ana`;
  `qualified` to `ana@example.com` (lower-case realm), for sssd with `use_fully_qualified_names = True`.

Constraints checked at start: Kerberos needs `--auth pam` or `--auth helper` (the delegated password has to be checked by
one of them; `--auth file` has nothing to check it against); `--tls-only` and a keytab do not go together; a realm, service
name or name form without the keytab is an error (a setting that does nothing is a mistake, not a default). The clock skew
allowed is 5 minutes (Kerberos' usual value), not a setting. With `--auth pam` the daemon checks the delegated password
itself, with today's limit: not root, PAM can check only the daemon's own account unless sssd or winbind answers for others.

On the domain side: the machine is joined (`adcli join`, `realm join` or `net ads join`), the service name is registered on
its account (`setspn -S TERMSRV/desk.example.com DESK$`, or `adcli join --service-name TERMSRV`), the keytab holds the
`TERMSRV` entries with AES256 (`klist -k -e /etc/waydesk/krb5.keytab` shows them), and the accounts resolve on this machine
(sssd or winbind in nsswitch), because `getpwnam` and PAM are what the existing login checks use.

## 6. Principal to account: the mapping rules

Input: the principal as sspi delivers it from the ticket: `Username::new_upn(first cname component, realm lower-cased)`, so
`ana@example.com` for a normal principal (NT-PRINCIPAL); an NT-ENTERPRISE name is parsed as written; any other name type is
refused by sspi before we see it. For an NT-ENTERPRISE name the ticket's realm is lost on the way (sspi `client_upn` passes the
name string alone), so rule 2 is then applied to the UPN suffix: `ana@company.com` is refused unless `company.com` is listed,
and a hostile KDC in a trusted realm that minted such a name would pass the realm check (a compromised KDC is outside the
threat model, section 7). Active Directory canonicalises the name a Windows client asks for and writes NT-PRINCIPAL into
service tickets, so in practice the realm is checked; the limit is a test in `kerberos.rs`
(`an_enterprise_name_is_judged_by_its_suffix_because_sspi_drops_the_realm`) until sspi exposes the realm. sspi keeps only the first component of a multi-component client name, so a service
principal `host/desk.example.com@EXAMPLE.COM` reaches us as `host@example.com` and would be a candidate for an account
called `host`; the password check is what stops it (a service has no password that PAM accepts), and a machine account
`DESK$@EXAMPLE.COM` is refused by rule 3 (`$` is not an account character).

1. The principal must have the form `account@realm` with exactly one `@`, no `\`, no `/`, nothing empty. Anything else:
   `bad_principal`.
2. The realm must be in `WAYDESK_KERBEROS_REALMS`, compared ASCII case-insensitively (the realm reaches us lower-cased).
   Otherwise `realm_not_allowed`. A trust between realms does not make the trusted realm's accounts welcome; list it.
3. The account part is lower-cased (ASCII) and must be 1 to 64 characters of ASCII letters, digits, `_`, `.` and `-`, not
   starting with `-`. Otherwise `bad_principal`. Domain names are case-insensitive and sssd lower-cases them, so `Ana` and
   `ana` are the same person; an MIT realm with distinct mixed-case principals is not supported by this rule, and the
   document says so.
4. `short`: the account is the lower-cased name. `qualified`: `name@realm`, realm lower-cased, which is how sssd presents
   fully qualified names. The result is a candidate name and nothing more: `lookup_user`, the login shell, the required
   group and the password check follow in the existing path, with their existing reasons (`unknown_user`, `not_in_group`, ...).
5. The delegated name must correspond to the principal: its account part (before `@` for a UPN, after `\` for a down-level
   name) must equal the principal's account part ASCII case-insensitively. A UPN suffix or a NetBIOS domain in the
   delegated name is not compared to the realm: Active Directory lets a user's UPN suffix differ from the realm
   (`ana@company.com` in the realm `AD.COMPANY.LOCAL` is the usual enterprise set-up, the ticket names `ana@ad.company.local`,
   and `mstsc` delegates the name as the person logged on), and a NetBIOS domain (`EXAMPLE\ana`) has no mapping to a realm
   without a domain lookup. Otherwise `delegated_mismatch`. The rule costs nothing and keeps a mismatched password from being
   counted as a failure of the mapped account; it is not what protects the account (the password check is).

The mapping is a port (`AccountMapper`) with one adapter (`RealmAllowlist`), so an `auth_to_local`-style adapter can follow
without touching the gate.

## 7. Threat model

| Threat or property | Before | With a keytab configured |
|---|---|---|
| Password on the wire | inside TLS; a man in the middle with an accepted certificate reads it | the ticket and the delegated password are encrypted under the Kerberos session key, and pubKeyAuth binds them to the certificate the client saw; a man in the middle with another certificate fails CredSSP. `mstsc` refuses to continue when NLA fails. |
| Password guessing from the network | counted per account and address, delayed, answered identically | a guesser needs a valid ticket for `TERMSRV/host` first, which the KDC issues only to an authenticated principal; the password check and its counters then apply as before. A principal that maps to nothing is refused after the same 4 s. Failures before an account is known (no ticket, a realm not listed, a bad name, a delegated mismatch) are not counted by the lockout counters, only by the pre-login limits per address and the 4 s answer: nothing can be guessed there. |
| Clients without a ticket | log in with a password (login screen or saved) | are refused at the X.224 or CredSSP step on the Kerberos listener: `mstsc` by IP address, a laptop outside the domain, FreeRDP without a ticket. The portal and browser stream are unaffected. This is a product decision for the installation (section 11). |
| NTLM | not offered (TLS login) | refused in SPNEGO (`!ntlm`); raw NTLM fails to decode. A Linux host has no NT hashes to check it against. |
| Realm | n/a | the client's realm is checked by us against the allowlist; sspi checks only that ticket and authenticator name the same client and does not check the service realm. |
| Key version and enctype | n/a | one key per service name, the newest AES256 key of the keytab; an older ticket fails to decrypt (refused); RC4 and DES tickets are refused. |
| Replay of an authenticator | n/a | a replayed transcript fails at pubKeyAuth when the client asked for mutual authentication (the usual case; section 8); the authenticator cache catches a repeat within one connection only. |
| Root helper | checks the password it is given on the connection that then asks for a session | unchanged: the same `Authenticate`, PAM, counters and audit; the helper learns of Kerberos only through a note after its own check. The daemon still cannot start a session for an account whose password the helper did not accept. |
| Compromised daemon | sees passwords in transit | also sees the keytab (the service's long-term key): with it an attacker can decrypt tickets for this host and impersonate this host to clients, as any compromised domain member can. The keytab is readable by the daemon's group only, 0640; the gateway key and the TLS private key are already in the same position. |
| Login screen | reachable by a client that sends no password | not shown on a Kerberos connection; the Client Info password is not consulted (the acceptor does not keep it under NLA), because the login has already happened in CredSSP. |
| A name from the wire in the logs | account names are logged escaped (`?`) or through `typed_name` | the principal is text the client chose (a KerberosString); it is logged escaped until the mapping accepted it, and the audit log takes it only through `plausible_name`. |
| Gateway port and browser | plain TLS, assertion line from the portal | unchanged. |
| Default installation | | unchanged: without `WAYDESK_KERBEROS_KEYTAB` the daemon offers `SSL` and the password paths run as before. |
| Audit | `login` per password check (helper) | the same `login` line, plus `login.kerberos` with the principal, written by the helper right after it. The daemon writes nothing. |

What it does not protect against: a compromised KDC or domain administrator (they own the accounts anyway); a client whose
policy delegates its logon password to any `TERMSRV/*` host, including a hostile one that holds no ticket for it (the client
fails pubKeyAuth there, so the password is not sent; this is CredSSP's design, documented for completeness); a ticket stolen
together with its session key from the client's own memory.

## 8. The replay cache

sspi keeps the replay cache (`authenticators_cache`, a `HashSet` of client name, service name, ctime and cusec) inside
`ServerProperties`, by value; `KerberosServerConfig::new_instance` clones it into every new acceptor. With one CredSSP server
per connection the cache is empty when it is checked, so a replayed AP-REQ is caught only when it is sent twice on the same
connection. There is no handle to share it between connections in 0.21.3.

Decision: accept and document the limit, which is smaller than it looks. When the client asks for mutual authentication
(CredSSP clients do: `mstsc` and FreeRDP set the mutual flag, and the AP-REQ then carries `MUTUAL-REQUIRED`), sspi answers
with an AP-REP that carries a sub-session key it draws at random for this acceptance (kerberos/server/mod.rs, the
`MUTUAL_REQUIRED` branch), and every later wrap and unwrap, pubKeyAuth and TSCredentials included, uses that key
(`get_encryption_key` prefers `sub_session_key`). A replayed transcript therefore decrypts the ticket and names the client,
but its pubKeyAuth was encrypted under the sub-session key of the original connection and fails here; the hook is never
reached and no password is delegated. Only a client that did not ask for mutual authentication (sspi then uses the client's
own authenticator subkey, which a transcript holds) leaves a window of `max_time_skew`. What a replay needs in any case: the
plaintext of the victim's TSRequests, which travelled inside the victim's TLS connection; an attacker who has that has also
broken that TLS session and could read the delegated password directly. pubKeyAuth binds the exchange to our certificate,
so a transcript captured by a man in the middle with another certificate does not replay against us. The service's 5-minute
skew window bounds the exposure of a transcript that did leak. This reading is from the sources, not from a test; test 9
records what a repeated AP-REQ does. Mitigations that would need more: a replay cache of our own would need the authenticator's fields, which sspi
does not expose; a shared cache needs an sspi change (a `Clone` of `ServerProperties` that shares an `Arc<Mutex<HashSet>>`),
worth proposing upstream. The security review should record this as an open item.

## 9. Out of scope

- Ticket-only login (no delegated password): needs a new helper request that starts a session on the daemon's word, that is,
  a decision to trust an identity claim from the daemon, which the threat model forbids today. A second design, if wanted.
- Remote Credential Guard, Restricted Admin, smart card and Windows Hello logons: they delegate no password; refused.
- A Kerberos credential cache in the session (file shares, `kinit`-free `ssh`): would follow from `pam_sss` in the session's
  PAM stack with the delegated password, which the helper has; not part of this.
- NTLM; a KDC lookup from the daemon; Kerberos User-to-User; channel bindings beyond CredSSP's pubKeyAuth (sspi discards the
  GSS checksum's channel binding, so nothing is lost that was there).
- Key rotation without a restart; several keytabs; a second RDP port for clients without a ticket (section 11).

## 10. Test plan

Environment (`contrib/qemu` has the VM tooling; `contrib/lab-kerberos` is a docker compose stand-in for steps 3, 4 and 12 with FreeRDP as the
client and the CI's binary, see its README.md): a Samba AD DC (`samba-tool domain provision --realm EXAMPLE.COM`), a Debian 13
server joined with `adcli join` or `realm join` (sssd), a Windows 11 client joined to the domain, all in QEMU on one host with a
private network and the DC as DNS. Service name: `samba-tool spn add TERMSRV/desk.example.com DESK$` (and the short name),
then `samba-tool domain exportkeytab --principal=TERMSRV/desk.example.com@EXAMPLE.COM /etc/waydesk/krb5.keytab` (or
`net ads keytab add TERMSRV`); `chown root:waydesk; chmod 0640`. `klist -k -e` must show aes256 entries.

1. **Unit tests, no domain:** keytab parser on bytes built in the test (version 2 record as in the research notes; version 1
   refused; RC4 skipped and named; highest kvno wins; AES256 preferred over AES128; holes and the zero-length end; a
   truncated record is an error); the mapping on strings (realm case, allowlist, `qualified`, bad names, the delegated rule);
   `Settings::from_values` refusing a keytab without realms. All in `cargo test`, run by the CI workflow in the Debian 13 container.
2. **Default unchanged:** without `WAYDESK_KERBEROS_KEYTAB`, FreeRDP and `mstsc` log in as before (login screen, saved password).
3. **Start-up checks:** a missing or unreadable keytab, a keytab without `TERMSRV` entries, realms not set: the daemon refuses
   to start with a message naming the setting.
4. **Single sign-on:** on the Windows client, logged on as `ana`, `mstsc desk.example.com`: the desktop opens as `ana` (with
   the GPO "Allow delegating default credentials" for `TERMSRV/*`, with no prompt; without it, after one password prompt).
   The audit log shows `login` (ok, user ana) and `login.kerberos` (principal `ana@example.com`); the journal shows the
   accepted line with the principal.
5. **Wrong password with a good ticket:** type a wrong password at `mstsc`'s prompt: refused after 4 s, `login` fail
   `bad_password`, Early User Authorization Result `AccessDenied` seen by the client, counters increment.
6. **No ticket:** `mstsc 10.0.0.5` (by address), or from a client outside the domain: refused at CredSSP; the journal says
   why (no supported mechanism / decode error), the audit log has no line (nothing authenticated).
7. **Realm and mapping:** a principal of a realm not in the list (a second realm in the test DC, or edit the allowlist) is
   refused with `realm_not_allowed`; `WAYDESK_KERBEROS_NAMES=qualified` with sssd `use_fully_qualified_names = True` logs in
   as `ana@example.com`; a principal with no local account is refused as `unknown_user` after 4 s.
8. **Delegated name mismatch:** with `mstsc`'s prompt, enter `bob` and bob's password while holding ana's ticket (the
   client then requests a ticket as bob; if the client refuses to do this, skip and note it): refused as `delegated_mismatch`
   or by the password check, never a session as another account.
9. **Clock skew and replay:** set the client's clock 10 minutes off: refused (`TimeSkew`). Replay: capture is not possible
   from outside TLS; test the in-connection cache only if a test client can send the AP-REQ twice; otherwise record the limit.
10. **Old key:** change the machine account password without updating the keytab: refused (decrypt fails); update the keytab,
    restart, login works again.
11. **Gateway and browser:** the portal's stream and a gateway RDP connection work unchanged with the keytab configured.
12. **FreeRDP on Linux as a second client:** `kinit ana@EXAMPLE.COM; xfreerdp3 /v:desk.example.com /sec:nla /u:ana /d:EXAMPLE.COM`
    (FreeRDP 3 does Kerberos through its own krb5). Confirms a client whose SPNEGO list differs from Windows' (section 11,
    MIC path). Note the exact versions and dates in the changelog entry when done.
13. **Two mechanism orders:** both clients list something other than Kerberos first (FreeRDP user-to-user, Windows NEGOEX;
    verified in the sources, section 11), so both take the mechListMIC round that the patched sspi lets through; confirm from a
    capture (Wireshark on the server's loopback side, with the TLS key) that the round is taken and the MIC verified, and
    that the server's debug log shows `No stored identity for the Kerberos acceptor` once per login.

## 11. Open questions

- **SPNEGO mechanism order (the MIC path), settled 2026-12-30.** Verified in the sources: FreeRDP 3 lists Kerberos user-to-user,
  Kerberos, NTLM (`winpr/libwinpr/sspi/Negotiate/negotiate.c`, `MechTable`); Windows lists NEGOEX, MS-KRB5, KRB5, NTLM. sspi knows
  neither user-to-user nor NEGOEX, so with every real client it takes Kerberos at the second position and, as RFC 4178 section 5
  demands when the client's first choice is not taken, requires the mechListMIC round. In that round sspi 0.21.3 called
  `Negotiate::set_auth_identity` before verifying the MIC: it looked the principal up in the identity list given at construction,
  before any principal is known, and failed with `NoCredentials` on the empty list, although the MIC itself is verified with the
  ticket's session key and the stored identity is read by nothing on the server side (`query_context_names` answers with the
  client the ticket named). The MIC round is therefore the normal path, not the exception, and the repository carries sspi as a
  patched copy (`patches/sspi`, `patches/sspi.diff`, one hunk: an empty list is no error when the mechanism is Kerberos). The
  alternative, placeholder identities for every allowed account, would have put the account list into the protocol library.
- **Case of the service name.** sspi matches the ticket's service name components byte for byte. A client that types
  `Desk.Example.com` may get a ticket whose name differs in case from the keytab's `desk.example.com` (whether the KDC
  canonicalises it is not verified; Samba's KDC matches case-insensitively, MIT's client library lower-cases the host, and
  Active Directory is believed to echo the name as requested). The adapter registers the name as written in the keytab and
  the host component lower-cased and upper-cased (adcli writes the short name as `TERMSRV/DESK`); `WAYDESK_KERBEROS_SPN` can
  add exact spellings. A mixed-case spelling typed by a person stays uncovered until sspi compares case-insensitively
  (worth proposing upstream). To be tested.
- **Clients without a ticket on the same port.** Offering `SSL` next to `HYBRID` would let a client that asks for plain TLS
  (FreeRDP with `/sec:tls`) keep the password login, at the cost of a downgrade path for clients that accept it; `mstsc`
  always asks for NLA and would still be refused without a ticket. A second RDP port (`WAYDESK_KERBEROS_BIND`) is the clean
  answer; `serve` takes the security per listener, so it is cheap to add. Not in this round.
- **Replay cache across connections** (section 8): propose a shareable cache upstream.
- **Key rotation**: a restart after `ktadd`; a `SIGHUP` reload or a re-read when the file's mtime changes could follow. The
  real pressure is the machine account's password renewal (sssd and adcli do it on their own, every 30 days by Active
  Directory's default) which rewrites `/etc/krb5.keytab` and leaves this copy stale; with one key per name and no kvno
  check every login then fails until the administrator exports again (section 5 says what to set until a re-read exists;
  the start-up line prints each key's kvno so a stale key is visible). Also whether `/etc/waydesk/krb5.keytab` is the
  right place against `/etc/krb5.keytab` (which the system's own services use and which is root-only; a `chgrp waydesk` and
  mode 0640 on it would let the daemon read the renewed key directly, if the renewing tool keeps the mode).
- **PAM with sssd and the delegated password**: with `krb5_store_password_if_offline` and the AD provider, a PAM check of the
  domain password works when the DC is reachable; what the per-account counters do when the DC is slow (the 4 s answer
  cannot hide a slower PAM stack) is already a known limit of the password path.
- **Audit field names**: `login.kerberos` with `principal`, next to the `login` line of the same connection, rather than
  a `method` field on `login` (that would need `Authenticate` to carry the method, a protocol change). Reviewers may prefer one line.
- **IronRDP and sspi versions**: sspi's server-side Kerberos is young (fixes land in every release up to 0.24); this design
  pins what `Cargo.lock` has (0.21.3). A bug found in testing is a reason to move IronRDP first, not to patch sspi; the
  mechListMIC round (first bullet) is the one exception so far, a one-hunk patch where no upstream version has the behaviour
  we need, carried the way the `ironrdp-server` copy is.

## 12. As built (2026-12-30, differences from the draft above)

- Built as drafted in commit cb3a7d4 (`patches/ironrdp-server/src/credssp.rs`, `src/keytab.rs`, `src/kerberos.rs`,
  `src/kerberoslogin.rs`, the settings in `src/main.rs`, the note `login.kerberos` in `src/helper.rs`); nothing has been tried
  against a domain yet, the compose lab in `contrib/lab-kerberos` is the first client test. The CI workflow is the only compiler.
- Rule 5 of section 6 compares the account parts only (the draft compared the UPN suffix with the realm too), because Active
  Directory lets a UPN suffix differ from the realm; the password check is what protects the account.
- The realm check cannot see the ticket's realm for an NT-ENTERPRISE client name (section 6); documented, not fixed: sspi 0.21.3
  gives the principal as one `Username`.
- Under HYBRID_EX the Early User Authorization Result is written after the hook, as upstream does; when the client has gone away
  before `AccessDenied` reaches it, the CredSSP error is reported rather than the failed write (upstream reports the write).
- Failures before an account is known are not counted by the lockout counters, on purpose: the counters are per account and
  address and exist to slow guessing; a client that has no ticket, a realm not listed or a name that is not an account has
  guessed nothing, and counting such failures per address would only let a hostile domain client lock its own address. The
  delegated password's check is counted exactly as a typed one.
- Verified from the sources during review (sspi 0.21.3): `kerberos,!ntlm` leaves `kerberos` as the only enabled package, so
  `negotiate_mech_type` selects MS-KRB5 or KRB5 and fails with `InvalidToken` when neither is offered; the proxy's placeholder
  identity is stored by `Negotiate::custom_set_auth_identities` and `Kerberos::custom_set_auth_identity` and read by nothing on
  the server side (names come from `ServerProperties::client`, keys from the ticket); `read_ts_credentials` refuses smart card
  and other credential types with an error before the `into_auth_identity().unwrap()` in `CredSspServer`, so a client cannot
  make it panic; the server side never sets `encryption_params.encryption_type`, so the sub-session key and every wrap use
  AES256 whatever the ticket's type (the AES256 rule of section 5); the ticket's service name is matched by components only,
  for the primary name and every `add_service_key` entry. Open, to be seen in the lab: sspi answers an MS-KRB5 SPNEGO
  selection with an AP-REP token that carries the plain KRB5 OID (`kerberos/server/mod.rs`, `oids::krb5()`); Windows is
  believed to accept it (MS-KILE describes the two as the same token format), not verified.
- The mechListMIC round is the normal path (section 11: FreeRDP 3 lists Kerberos user-to-user first, Windows NEGOEX), and sspi
  0.21.3 failed it with `NoCredentials` for an acceptor without stored identities before looking at the MIC. `patches/sspi` is a
  copy of sspi 0.21.3 with one change in `Negotiate::set_auth_identity` (`src/negotiate/mod.rs`): an empty identity list is no
  error when the negotiated mechanism is Kerberos, whose `verify_mic_token` uses the ticket's session key alone. `Cargo.toml`
  patches `sspi` to that path next to `ironrdp-server`, `Cargo.lock` records it as a path crate, and `patches/sspi.diff` is the
  whole change. The warning in `credssp.rs` for a `NoCredentials` error now points at a build without the patched copy. Not yet
  seen passing in the lab at the time of writing.

- **picky-asn1-der 0.5.8 or later is required** (Cargo.lock, 2026-12-30). FreeRDP's SPNEGO NegTokenTarg carries only a responseToken, no negState; picky-asn1-der up to 0.5.7 left the decoder in raw-DER mode after the absent `Optional` field, so the responseToken came out wrong and sspi's Kerberos acceptor answered "expected TgtReq or ApReq" to a correct AP-REQ (picky-rs #592, the regression IronRDP #2371; `src/kerberos.rs`, tests `freerdp_ap_req`). sspi 0.21.3 asks for `picky-asn1-der = "0.5"`, so the lockfile pins the fixed version; a lockfile regenerated from scratch takes it or a later one by itself.
