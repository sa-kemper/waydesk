# The Kerberos lab: a domain, a server and a client in docker compose

A stack of three containers that proves the Kerberos login over NLA of `docs/KERBEROS-DESIGN.md` end to end on a developer machine with
Docker, with the binary the CI built. Nothing is compiled on the machine, and no real domain is touched.

- `dc`: a Samba Active Directory domain controller for the realm `EXAMPLE.TEST` (Debian 13's Samba), provisioned on the first start. It
  makes the account `ana`, the computer account `waydesk` with the service name `TERMSRV/waydesk.example.test` (the name a client asks the
  domain for when it connects to that host), pins AES on it and exports the name's key into a shared volume as the keytab.
- `server`: Debian 13 with the libraries the package depends on, `libpam-krb5`, and `waydesk-server` from the CI artifact, started as root
  in development mode with `--auth pam` and the Kerberos flags (`server/entrypoint.sh`). PAM checks the delegated password against the domain
  controller (`server/pam-waydesk-server`), as a joined machine with sssd or winbind would.
- `client`: Debian 13 with FreeRDP 3 (3.15 in trixie). It gets a ticket for `ana` with `kinit` and a service ticket with `kvno` (the plain
  Kerberos checks), then connects once with `xfreerdp3 /sec:nla /auth-pkg-list:'!ntlm,kerberos' +auth-only` as `ana@EXAMPLE.TEST` and ends
  with FreeRDP's exit code. `+auth-only` stops the client after activation, and FreeRDP announces that with an ERROR-level line
  (`Authentication only, exit status ...`): that line is normal, the exit code is what counts.

What a PASS proves: the server read the keytab and offered NLA with Kerberos only; the client got a ticket for `TERMSRV/waydesk.example.test`
from the domain and the server decrypted it; the server mapped `ana@EXAMPLE.TEST` to the account `ana`, checked the delegated password
through PAM (pam_krb5 against the KDC, with the KDC's answer verified against the keytab) and logged `login accepted (Kerberos ticket, password
checked)` for `ana`; the connection went on to activation. What it does not prove: a Windows client (its NEGOEX-first mechanism list takes the same
mechListMIC round as FreeRDP's, not tried; its credential delegation policy), a session (there is no sway in the server image: the server logs `cannot create session` after the login,
which is expected here), the root helper's path (`--auth helper`, so no `login.kerberos` audit line is written in this lab; the daemon's own
log line is what is read), and the replay cache.

## What it needs

- Docker with compose v2 (`docker compose version`), and about 2 GB of disk for the three images and the domain.
- A GitHub token that can read the repository's Actions artifacts: the one git's credential helper holds for `github.com` is used, else
  `GITHUB_TOKEN`. A classic token needs the `repo` scope, a fine-grained one `actions: read`. The repository is read from the git remote
  `fork`, else `origin`, and the branch is the one checked out; `fetch-artifact.sh --repo OWNER/NAME --branch NAME` overrides both.
- A successful run of the CI workflow on that branch within the last 7 days (the artifact's life): push, wait for the green run.
- `curl` and `python3` on the machine (the fetch reads the API's answers and unpacks the zip with them).

## Running it

```
contrib/lab-kerberos/run.sh
```

The first run builds the three images (one `apt-get` each) and provisions the domain: 5 to 10 minutes on a laptop, most of it downloads.
Later runs reuse the images and the provisioned domain and take about a minute. The last lines say `PASS` or `FAIL` and why; the server's
log of the run is in `.logs/server.log`, and `docker compose logs dc` or `client` (run in this directory) show the rest. The containers are
left stopped for a look.

`run.sh --tls` runs the same stack with plain TLS login instead of NLA: the daemon is not given the keytab (pam_krb5 still reads it to
check the KDC's answer), the client sends the password inside TLS, and PAM still checks it against the domain. It passes when the domain, the accounts and pam_krb5 are right; if it passes and the plain run
fails, the problem is in the NLA path (the service name, the keytab's keys, the mechanism the client offers). `run.sh --no-fetch` keeps the
binaries already in `.artifact/`.

```
contrib/lab-kerberos/run.sh --down
```

stops and removes the containers and the volumes (the domain is provisioned again on the next run); the images stay until
`docker image prune` or `docker compose down --rmi all`.

## Reading a FAIL

`run.sh` prints the client's exit code with its meaning (131 connection failed, 132 authentication failed, 133 the server did not offer what
the client asked for, 134 logon failure, 150 the KDC was not reachable, 154 wrong password, 124 the client's 90 s limit; the codes are
FreeRDP's `XF_EXIT_*`) and whether the server logged the accepted line, then the last 40 lines of the server's log. Places to look:

- The domain controller did not become healthy (compose says a dependency failed): `docker compose logs dc`. Provisioning needs the
  `security.NTACL` extended attribute on sysvol; if Samba complains about it, change `cap_add: [SYS_ADMIN]` to `privileged: true` in
  `compose.yml` (the Samba project's own advice for a domain controller in a container). The entrypoint stops when it cannot pin AES on
  the computer account (without `msDS-SupportedEncryptionTypes` Samba's KDC encrypts the service ticket with the RC4 key, which the server
  does not use) and when `TERMSRV/waydesk.example.test` has no `aes256-cts-hmac-sha1-96` key in the keytab.
- The server did not start: its log begins with the keytab's entries (`klist -ket`) and the daemon's start-up line `login: Kerberos (NLA) on
  the RDP port`; a keytab the daemon cannot use is refused with a message naming `--kerberos-keytab`. A library the CI binary needs but the
  image lacks shows up as the image build failing at the `ldd` step (add the package to `server/Dockerfile`).
- The client's `kinit` or `kvno` failed (its log, before the `xfreerdp3` line): the KDC, ana's password or the service name, not RDP.
- `Kerberos login refused` with a `reason` in the server's log: the daemon's own rules (`realm_not_allowed`, `delegated_mismatch`,
  `empty_password`); `login rejected (PAM)` right before: pam_krb5 said no (its own messages are in the same log, as the daemon runs it
  in-process).
- `sspi found no stored identity in the mechListMIC round` in the server's log, and the client ended with 132: the binary under test was
  built without the patched sspi (`patches/sspi.diff`). FreeRDP 3 lists the Kerberos user-to-user mechanism (OID 1.2.840.113554.1.2.2.3)
  first and plain Kerberos second (`winpr/libwinpr/sspi/Negotiate/negotiate.c`, `MechTable`; `/auth-pkg-list` can take NTLM out but has no
  switch for user-to-user), and Windows lists NEGOEX first; sspi's acceptor knows neither, picks Kerberos at the second position and, as
  RFC 4178 demands when the client's first choice is not taken, runs the mechListMIC round. Unpatched, sspi 0.21.3 looked the principal up
  there in a list of accounts it was never given and failed with `NoCredentials` before verifying the MIC; the copy in `patches/sspi` lets
  a Kerberos acceptor through with an empty list and verifies the MIC with the ticket's session key (`docs/KERBEROS-DESIGN.md`, section
  11). The ticket was never looked at. `run.sh` names this case; the remedy is a newer artifact (`run.sh` without `--no-fetch`, after a
  green run of a commit that has `patches/sspi`), not a change in the lab or the domain.

## Secrets

Everything in here is throwaway and public: the domain Administrator's password (`Passw0rd!Lab`), ana's (`Passw0rd!Ana`) and the
computer account's random one exist only inside the lab's network and volumes. `LAB_ADMIN_PASSWORD` and `LAB_ANA_PASSWORD` in the
environment of `run.sh` replace the two (the Administrator's has to meet Samba's complexity rule: three kinds of characters, at least seven).
The GitHub token never enters the repository or the images: `fetch-artifact.sh` reads it from git or the environment and sends it to
`api.github.com` only. `.artifact/` and `.logs/` are ignored by git.

## Files

- `run.sh`: fetch, build, run, verdict. `fetch-artifact.sh`: the CI artifact `waydesk-server-debian13` into `.artifact/`.
- `compose.yml`: the three services, one private network, the volumes `dc-data`, `dc-etc` (the domain) and `shared` (the keytab).
- `dc/`: the domain controller's image and entrypoint (provision, accounts, service name, keytab, then `samba` in the foreground).
- `server/`: the server's image, `krb5.conf` (the KDC by name, no canonicalisation, `verify_ap_req_nofail`), the PAM service file (pam_krb5
  takes the first name in the keytab, `TERMSRV/waydesk.example.test`, as the service it checks the KDC's answer with; if it cannot read the
  keytab it falls back to the library's default, which `verify_ap_req_nofail` then turns into a refusal) and the entrypoint (certificate,
  then `waydesk-server --auth pam --kerberos-keytab ... --kerberos-realms EXAMPLE.TEST`).
- `client/`: the client's image, `krb5.conf` and the entrypoint (`kinit`, `kvno`, `xfreerdp3 +auth-only`).
