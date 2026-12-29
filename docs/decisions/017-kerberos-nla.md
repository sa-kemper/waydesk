# 017: Kerberos login over NLA, off without a keytab

Date: 2026-12-29. Status: proposed.

## Problem
[009](009-network-exposure-and-login.md) left "no NLA" open: the RDP login is a password inside TLS, because PAM answers only "right or wrong" and cannot take part in CredSSP. Offices with Active Directory expect what a Windows session host gives them: a domain-joined PC opens the desktop with the Kerberos ticket it already holds, with no second password prompt, and clients without a ticket are kept off the port. Windows' `mstsc` always asks for NLA; without it the server has to show a login screen or rely on a saved password (0.6.1, [issue #2](https://github.com/zhoorta/waydesk/issues/2)). `docs/KERBEROS-ISSUE.md` asks how far the pinned IronRDP and sspi can take us.

## Decision
- **Kerberos is the gate, the password is still the lock** (variant A of `docs/KERBEROS-DESIGN.md`). With a keytab configured the RDP port offers NLA only; the daemon accepts a client whose ticket for `TERMSRV/HOST` decrypts with the machine's key and whose principal maps to an account, then hands the account name and the password the client delegated to the existing password check: the root helper's `Authenticate` with `--auth helper`, `PamPolicy::authenticate` with `--auth pam`. The helper's protocol, PAM check, counters, 4 s answer and `login` line are untouched; a second audit line, `login.kerberos` with the principal, follows the `login` line on the same connection.
- **Our own CredSSP sequence in the patched `ironrdp-server`** (`patches/ironrdp-server/src/credssp.rs`): Kerberos only (`kerberos,!ntlm`), every principal accepted by the proxy and recorded, the delegated identity kept, the Early User Authorization Result answered under HYBRID_EX, a hook `KerberosLoginHandler` shaped like `CredentialValidator`. `RdpServerSecurity::HybridKerberos`, `with_hybrid_kerberos`, `with_kerberos_login_handler`; sspi reaches the daemon as `ironrdp_server::sspi`.
- **A pure keytab reader** (`src/keytab.rs`, the MIT format, unit-tested on bytes) and **two ports with one adapter each** (`src/kerberos.rs`): `ServiceKeys` / `Keytab` (the newest AES256 key of every `TERMSRV/...` entry, registered as written and with the host part lower- and upper-cased), `AccountMapper` / `RealmAllowlist` (`account@realm`, realm on the list, name well formed, `short` or `qualified`). The gate (`src/kerberoslogin.rs`) applies them and the delegated-name rule, then the existing password check.
- **Settings**: `WAYDESK_KERBEROS_KEYTAB`, `WAYDESK_KERBEROS_REALMS` (required with the keytab), `WAYDESK_KERBEROS_SPN`, `WAYDESK_KERBEROS_NAMES`, each with a flag; a realm, name or name form without the keytab is an error; Kerberos needs `--auth pam` or `--auth helper` and excludes `--tls-only`.
- **One RDP listener switches**; the gateway port keeps plain TLS (the browser client has no Kerberos). **The default installation is unchanged**: without the keytab the daemon offers `SSL` and the password paths run as before.

## Why
- The helper never trusts an identity claim from the daemon (`docs/THREAT-MODEL.md`: it cannot start a session for an account that did not authenticate on the same connection). Delegating the password through CredSSP is what Windows session hosts do, and with sssd or winbind that password is the domain password, so the existing check just works and Kerberos adds a lock rather than replacing one.
- IronRDP's own `accept_credssp` accepts one pre-loaded account, allows NTLM and throws the delegated identity away; sspi 0.21.3 exposes the principal only through the `CredentialsProxy`. About 200 lines adapted from `ironrdp-acceptor`'s sequence, inside the copy the repository already patches ([003](003-ironrdp-patched-copy.md)), are smaller than moving IronRDP or patching sspi.
- A ticket is checked by local computation: the daemon talks to no KDC, so its sandbox (`IPAddressDeny`, `ProtectSystem=strict`) does not change; the keytab is one file, root:waydesk 0640.
- Ports and adapters where the repository had no precedent, so an `auth_to_local`-style mapper or another key source can follow without touching the protocol code; everything that can be tested without a domain (parser, mapping, settings) is a unit test.

## Cost and risks
- sspi's server-side Kerberos is young (fixes land in every release up to 0.24); the design pins what `Cargo.lock` has and names a move of IronRDP, not a patch of sspi, as the answer to a bug.
- The authenticator replay cache lives in the per-connection acceptor and cannot be shared in sspi 0.21.3: a replayed transcript fails at pubKeyAuth when the client asked for mutual authentication (the usual case), otherwise a 5 minute window remains; a replay needs the plaintext of the victim's TLS session anyway. An upstream proposal, not a change here.
- AES256 only: sspi encrypts with AES256 whatever the ticket's type; AES128 keys are a fallback with a warning, RC4 is refused. The service account must have AES256 enabled.
- Clients without a ticket are locked out of the RDP port when the keytab is set (`mstsc` by IP address, a laptop outside the domain); a second port for them is a small follow-up, not built now.
- The SPNEGO mechanism order of real clients is not verified from sources: if a client lists something other than Kerberos first, sspi needs a mechListMIC round this design cannot satisfy and the failure is loud. The case of the service name in tickets is covered for the written, lower- and upper-cased spellings only.
- Key rotation needs a restart, and sssd or adcli renew the machine account's password on their own (Active Directory: every 30 days) and rewrite `/etc/krb5.keytab`, not the daemon's copy: until a re-read exists, the administrator exports again and restarts, or turns the renewal off.
- Failures before an account is known are not counted by the lockout counters, only by the pre-login limits per address and the 4 s answer; nothing can be guessed there.
- Smart card and Windows Hello logons delegate no password and are refused; a ticket-only login would need the helper to trust the daemon's word, a decision for another record.
- Nothing has been tried against a domain yet; `docs/KERBEROS-DESIGN.md` section 10 is the test plan.

## Plan
1. WP1: the patched crate (the CredSSP sequence, the security variant, the builder options, the hook); `Cargo.lock` gains one edge; `patches/ironrdp-server.diff` regenerated.
2. WP2: `src/keytab.rs` and `src/kerberos.rs` with their tests.
3. WP3: this record, `.github/workflows/ci.yml` (the Debian 13 build container as the only compiler), `packaging/default-waydesk`, `docs/REFERENCE.md`, `docs/GUIDE.md`, `docs/ACCESS.md`, `docs/THREAT-MODEL.md`, `docs/AUDIT-DESIGN.md`, `CHANGELOG.md`.
4. WP4: `src/main.rs` (settings, the listener's security), `src/kerberoslogin.rs` (the gate), the audit note `login.kerberos` through `proto.rs`, `helper.rs` and `helperclient.rs`.
5. The domain test (design section 10), then the status of this record changes.

## Evidence
`docs/KERBEROS-DESIGN.md` (the design, the threat table, the replay cache, the test plan), `docs/KERBEROS-ISSUE.md` (the question), the sources of sspi 0.21.3 (`src/credssp/`, `src/kerberos/server/`, `src/negotiate.rs`), ironrdp-acceptor 0.10.0 (`src/credssp.rs`, `src/connection.rs`) and ironrdp-connector 0.10.0 as pinned by `Cargo.lock`; [003](003-ironrdp-patched-copy.md), [009](009-network-exposure-and-login.md).
