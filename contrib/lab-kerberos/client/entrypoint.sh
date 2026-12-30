#!/bin/sh
# The lab's client: waits for the server's RDP port, shows what the domain says about ana and the service name (kinit, kvno: the two checks
# that tell a domain problem from an RDP one), then connects once with xfreerdp3 in authentication-only mode and ends with the exit code
# of xfreerdp3, after a line "LAB CLIENT: exit N" that run.sh reads. 0 means the login went through to activation (FreeRDP 3.15 decides
# +auth-only only after the activation it waits up to 9 s for, then maps "no error" to 0: xf_client.c, freerdp.c); 131 connection
# failed, 132 authentication failed (CredSSP ended in an error), 133 negotiation failed (the server offered no NLA), 134 logon failure,
# 150 the KDC was not reachable, 154 wrong password, 124 the 90 s limit.
#
# LAB_MODE=nla (default): /sec:nla with NTLM taken out of the client's list (the server refuses NTLM). The list FreeRDP 3 then sends in
# SPNEGO is Kerberos user-to-user first, then Kerberos (negotiate.c lists the user-to-user mechanism first and has no switch for it);
# see README.md, "Reading a FAIL". LAB_MODE=tls: /sec:tls, the password in the TLS connection (run.sh --tls). ANA_PASSWORD: ana's
# domain password.
set -u
SERVER=waydesk.example.test
MODE=${LAB_MODE:-nla}
PASSWORD=${ANA_PASSWORD:-Passw0rd!Ana}

echo "lab client: waiting for $SERVER:3389"
for _ in $(seq 1 60); do
    nc -z -w 2 "$SERVER" 3389 2>/dev/null && break
    sleep 2
done
if ! nc -z -w 2 "$SERVER" 3389 2>/dev/null; then
    echo "lab client: $SERVER:3389 did not open in 2 minutes (docker compose logs server)" >&2
    echo "LAB CLIENT: exit 131"
    exit 131
fi

# A ticket for ana, and a service ticket for the server's name, as plain Kerberos: proves the KDC, the password and the service name
# before RDP is involved. Then the ticket cache is removed, so that xfreerdp3 gets its ticket with the password it is given, as a
# Windows client would with its logon.
if printf '%s\n' "$PASSWORD" | kinit ana@EXAMPLE.TEST; then
    klist
    kvno TERMSRV/waydesk.example.test || echo "lab client: no service ticket for TERMSRV/waydesk.example.test (is the service name on the computer account?)" >&2
    kdestroy
else
    echo "lab client: kinit as ana@EXAMPLE.TEST failed: the KDC is not reachable, or the password is not ana's" >&2
fi

case "$MODE" in
    nla) set -- /sec:nla /auth-pkg-list:'!ntlm,kerberos' ;;
    tls) set -- /sec:tls ;;
    *) echo "lab client: LAB_MODE is nla or tls, not $MODE" >&2; echo "LAB CLIENT: exit 2"; exit 2 ;;
esac
echo "lab client: xfreerdp3 /v:$SERVER /u:ana /d:EXAMPLE.TEST $* /cert:ignore +auth-only"
# The realm, not the short domain name: FreeRDP takes /d: as the Kerberos realm. The connection runs on to activation before
# authentication-only mode stops it, so a server that never activates would hang: 90 s is the limit.
timeout 90 xfreerdp3 /v:"$SERVER" /u:ana /d:EXAMPLE.TEST /p:"$PASSWORD" "$@" /cert:ignore +auth-only /log-level:DEBUG
rc=$?
echo "LAB CLIENT: exit $rc"
# docker compose stops the server the moment this container ends. With plain TLS the server checks the password (and writes its
# accepted line) only after activation, which is when the client leaves: a short wait so that the line is in the log run.sh reads.
sleep 3
exit "$rc"
