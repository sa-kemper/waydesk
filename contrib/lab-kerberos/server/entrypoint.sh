#!/bin/sh
# Starts waydesk-server in the lab: waits for the keytab the domain controller exports, makes a self-signed certificate the way the package's
# postinst does, and runs the daemon in development mode as root with --auth pam (the daemon checks the delegated password itself, no helper).
# Everything the daemon is given is below; the Kerberos settings are the flags of src/main.rs (--kerberos-keytab, --kerberos-realms,
# --kerberos-spn, --kerberos-names; WAYDESK_KERBEROS_* would do the same from the environment).
#
# LAB_MODE=nla (default): the Kerberos login. LAB_MODE=tls: no keytab, plain TLS login with the password checked by pam_krb5 (run.sh --tls).
# WAYDESK_LOG: the log filter (debug, set by compose.yml).
set -eu
KEYTAB=/shared/waydesk.keytab
MODE=${LAB_MODE:-nla}

echo "lab server: waiting for the keytab $KEYTAB"
for _ in $(seq 1 60); do
    [ -s "$KEYTAB" ] && break
    sleep 2
done
if [ ! -s "$KEYTAB" ]; then
    echo "lab server: no keytab after 2 minutes; the domain controller did not export one (docker compose logs dc)" >&2
    exit 1
fi
echo "lab server: the keytab holds"
klist -ket "$KEYTAB"

mkdir -p /etc/waydesk
if [ ! -f /etc/waydesk/key.pem ]; then
    # The line of packaging/debian/postinst with the lab's name; the client ignores the certificate anyway (/cert:ignore).
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=waydesk.example.test" -addext "subjectAltName=DNS:waydesk.example.test" \
        -keyout /etc/waydesk/key.pem -out /etc/waydesk/cert.pem >/dev/null 2>&1
    chmod 600 /etc/waydesk/key.pem
fi

# Sound and the clipboard need a session, which never starts here (no sway in this image): off, so they cannot fail noisily.
set -- --bind 0.0.0.0:3389 --cert /etc/waydesk/cert.pem --key /etc/waydesk/key.pem --auth pam --require-group waydesk-users --no-audio --no-clipboard
case "$MODE" in
    nla) set -- "$@" --kerberos-keytab "$KEYTAB" --kerberos-realms EXAMPLE.TEST --kerberos-spn TERMSRV/waydesk.example.test --kerberos-names short ;;
    tls) ;;
    *) echo "lab server: LAB_MODE is nla or tls, not $MODE" >&2; exit 1 ;;
esac
export WAYDESK_LOG="${WAYDESK_LOG:-debug}"
echo "lab server: waydesk-server $*"
exec /usr/local/bin/waydesk-server "$@"
