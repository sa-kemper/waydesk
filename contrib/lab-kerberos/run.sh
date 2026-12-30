#!/bin/sh
# Runs the Kerberos lab (README.md) and says PASS or FAIL: fetches the binaries the CI built, builds the three images, starts the domain
# controller, the server and the client, and reads the result from the client's exit code and the server's log.
#
#   contrib/lab-kerberos/run.sh              the Kerberos login over NLA
#   contrib/lab-kerberos/run.sh --tls        the same stack with plain TLS login, pam_krb5 checking the password against the domain (no NLA),
#                                            to tell a domain or PAM problem from an NLA one
#   contrib/lab-kerberos/run.sh --no-fetch   keep the binaries in .artifact/ (no GitHub access)
#   contrib/lab-kerberos/run.sh --down       stop everything and remove the containers and the volumes (the domain); the images stay
#
# PASS needs both: the client ended with 0 (xfreerdp3 got through to activation) and the server's log has its accepted line for ana
# (kerberoslogin.rs: "login accepted (Kerberos ticket, password checked)"; with --tls auth.rs: "login accepted (PAM)"). FAIL prints why
# and the last 40 lines of the server's log; the whole log is in .logs/server.log, and docker compose logs dc / client show the rest.
# The containers are left stopped for a look; --down removes them. Returns 0 on PASS, 1 on FAIL.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"
MODE=nla
FETCH=yes

usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; }

for arg in "$@"; do
    case "$arg" in
        --down) exec docker compose down -v --remove-orphans ;;
        --tls) MODE=tls ;;
        --no-fetch) FETCH=no ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument $arg" >&2; usage >&2; exit 2 ;;
    esac
done
docker compose version >/dev/null 2>&1 || { echo "docker compose (v2) is needed" >&2; exit 1; }

if [ "$FETCH" = yes ]; then
    ./fetch-artifact.sh
fi
[ -x .artifact/waydesk-server ] || { echo "no .artifact/waydesk-server: run fetch-artifact.sh (or run.sh without --no-fetch)" >&2; exit 1; }
[ -f .artifact/SOURCE ] && { echo "binary:"; sed 's/^/    /' .artifact/SOURCE; }

export LAB_MODE=$MODE
mkdir -p .logs
echo "lab: starting (mode $MODE); the first run builds three images and provisions a domain, which takes several minutes"
rc=0
docker compose up --build --abort-on-container-exit --exit-code-from client || rc=$?

# The daemon colours its log (tracing writes escape codes whether or not a terminal reads them); plain text for grep and for the file.
ESC=$(printf '\033')
docker compose logs --no-color server 2>/dev/null | sed "s/$ESC\[[0-9;]*m//g" > .logs/server.log || true

case "$MODE" in
    nla) WANT='login accepted \(Kerberos ticket, password checked\).* user=ana( |$)'; WHAT='the Kerberos login line for ana' ;;
    tls) WANT='login accepted \(PAM\).* user="ana"( |$)'; WHAT='the PAM login line for ana' ;;
esac
found=no
grep -Eq "$WANT" .logs/server.log && found=yes

if [ "$rc" -eq 0 ] && [ "$found" = yes ]; then
    echo "PASS ($MODE): the client ended with 0 and the server logged $WHAT:"
    grep -E "$WANT" .logs/server.log | sed 's/^/    /'
    exit 0
fi

echo "FAIL ($MODE):"
case "$rc" in
    0) echo "  - the client ended with 0" ;;
    124) echo "  - the client hit its 90 s limit: the connection hung (the server never activated, or the KDC never answered)" ;;
    131) echo "  - the client ended with 131: the connection failed (the server did not listen, or closed before the login)" ;;
    132) echo "  - the client ended with 132: authentication failed (the ticket or the delegated password was refused; see the server's log)" ;;
    133) echo "  - the client ended with 133: negotiation failed (the server did not offer what the client asked for: NLA in nla mode, TLS in tls mode)" ;;
    134) echo "  - the client ended with 134: logon failure" ;;
    150) echo "  - the client ended with 150: the KDC was not reachable from the client (docker compose logs dc; the client's own kinit above it)" ;;
    154) echo "  - the client ended with 154: the KDC refused ana's password" ;;
    *) echo "  - the client ended with $rc (xfreerdp3's code, or docker compose's when a container did not start: docker compose logs dc client)" ;;
esac
if [ "$found" = yes ]; then
    echo "  - the server logged $WHAT"
else
    echo "  - the server did not log $WHAT"
fi
if grep -q "sspi found no stored identity in the mechListMIC round" .logs/server.log; then
    echo "  - sspi failed the mechListMIC round for want of a stored identity. FreeRDP 3 lists Kerberos user-to-user first, so that round"
    echo "    is taken on every login, and the patched sspi (patches/sspi.diff) lets it through; this binary was built without it (an"
    echo "    older artifact, or a Cargo.toml without the sspi line). The ticket itself was never looked at: a build, not a lab or"
    echo "    domain problem (README.md, Reading a FAIL)"
fi
if [ -s .logs/server.log ]; then
    echo "the last 40 lines of the server's log (.logs/server.log):"
    tail -n 40 .logs/server.log | sed 's/^/    /'
else
    echo "the server wrote no log (it did not start: docker compose logs dc):"
    docker compose logs --no-color dc 2>/dev/null | tail -n 40 | sed 's/^/    /' || true
fi
exit 1
