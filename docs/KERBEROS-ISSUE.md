# Sign in with Kerberos: NLA (CredSSP) for domain-joined clients

## Why

Today every RDP login to Waydesk is a password typed into the client (or the login screen), sent inside TLS and checked by the root helper through PAM. That is fine for a small group of people on a VPN. It does not fit an office with Active Directory, where people already have a Kerberos ticket on their Windows PC and expect the remote desktop to just open, the way it does with a Windows session host.

`docs/decisions/009` lists "no NLA" as an open item, and `docs/PORTAL-DESIGN.md` asks whether CredSSP and domain sign-in through IronRDP are possible. This issue is the first concrete answer: yes, and here is the smallest version that is worth having.

## What a person would see

A domain-joined Windows PC connects with `mstsc host.example.com`. No password prompt. The desktop opens as the matching Linux account. On the server, the audit log shows a login with the method `kerberos` and the principal `ana@EXAMPLE.COM`.

Clients without a ticket (a laptop at home, FreeRDP without a domain, the browser) keep working the way they do now, on a listener that is not switched to Kerberos.

## How it works (variant A: Kerberos gate, password still checked by the helper)

CredSSP is interesting for us for a reason that is easy to miss: at the end of the exchange the client **delegates its credentials** to the server (user, domain and password, encrypted with the Kerberos session key). That is how Windows session hosts log the user on. We can use the same thing:

1. The RDP listener offers HYBRID (NLA) in the X.224 negotiation when a keytab is configured.
2. The daemon runs CredSSP with SPNEGO restricted to Kerberos. The client's service ticket for `TERMSRV/host.example.com` is decrypted with the key from the keytab. NTLM is refused, because a Linux host has no NT hashes to check it against.
3. The Kerberos principal is mapped to a local account: realm must be on an allowlist, the realm is stripped (or kept, for sssd setups with fully qualified names), then the usual checks apply: the account exists, has a login shell, is in `waydesk-users`.
4. The **delegated password** goes down the existing path to the root helper (`Authenticate`), which checks it with PAM as it does today. With sssd or winbind that is the AD password, so this just works.
5. The helper starts the session exactly as before.

The point of step 4 is that the root helper and the threat model do not change at all: the helper still never starts a session for an account whose password it has not checked itself. Kerberos adds a second lock to the same door, and gives the user single sign-on.

## What changes

- `patches/ironrdp-server`: our own small CredSSP sequence (IronRDP's built-in one accepts only one pre-loaded account, hard-codes NTLM-or-Negotiate without a package list, and throws the delegated credentials away). It returns the principal and the delegated identity to the server.
- A keytab reader for the MIT format (there is none in sspi-rs) and a small `kerberos` module with two ports: a key store (keytab adapter) and an account mapper (realm-strip adapter, room for an `auth_to_local` adapter later).
- `src/main.rs`: security mode per listener instead of global. The gateway port for the browser stays plain TLS.
- Configuration in `/etc/default/waydesk`: `WAYDESK_KERBEROS_KEYTAB`, `WAYDESK_KERBEROS_REALMS`, and a note about `TERMSRV/<fqdn>`.
- A GitHub Actions workflow that builds and tests in the Debian 13 build container, so this change and the ones after it get checked without a local toolchain.
- Docs: a design note, GUIDE, ACCESS, the threat model and decision 009.

## What does not change

- The root helper, its protocol and its PAM service.
- Login screen, tickets, portal, browser stream.
- The default installation: without a keytab nothing is different.

## Out of scope for this issue

- Ticket-only login without a delegated password (Remote Credential Guard, Restricted Admin, or local accounts whose password is not the AD one). That needs a new helper request and a decision about trusting the daemon's identity assertion. Worth a second issue once this one works.
- A Kerberos credential cache inside the session (for file shares). Would follow from running `pam_sss` in the session's PAM stack.
- NTLM.

## Things to verify while building

- The sspi acceptor keeps its replay cache inside `ServerProperties`; it has to be shared across connections, not rebuilt per connection.
- sspi does not check the realm of the service principal; we check the client's realm ourselves.
- `mstsc` picks HYBRID whenever it is offered and does not fall back to TLS, so a Kerberos listener is for domain clients only. Connecting by IP address yields no ticket.
- sspi's server-side Kerberos is young (0.16 in 2025, fixes up to 0.24). Our IronRDP pins sspi 0.21; if we hit a bug, an IronRDP upgrade comes first.

## Test setup

A Samba AD DC and a domain-joined Windows 11 client in QEMU (`contrib/qemu`), the server joined with `adcli` or `realm`, `setspn -S TERMSRV/host.example.com`, sssd for the accounts. Success: desktop opens without a prompt, audit shows `kerberos`, a client with no ticket is refused with a clear message, and a replayed authenticator is refused.

Happy to hear objections, especially on the account mapping and on where the keytab should live (`root:waydesk` 0640 is the proposal).
