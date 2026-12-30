#!/bin/sh
# The domain controller of the Kerberos lab. On the first start it provisions the domain EXAMPLE.TEST, makes the account ana (the person who
# logs in) and the computer account waydesk with the service name the clients ask for (TERMSRV/waydesk.example.test), and exports that
# name's key into the shared volume as the keytab the server reads. Then, on every start, it runs samba in the foreground. The database
# lives in /var/lib/samba (a volume), so a second start skips the provisioning.
#
# Variables (compose.yml sets them): ADMIN_PASSWORD (the domain Administrator; has to meet the domain's complexity rule: three kinds of
# characters, at least seven), ANA_PASSWORD (what the client types), SAMBA_DEBUG (samba's log level, 1).
set -eu
REALM=EXAMPLE.TEST
DOMAIN=EXAMPLE
SPN=TERMSRV/waydesk.example.test
KEYTAB=/shared/waydesk.keytab
ADMIN_PASSWORD=${ADMIN_PASSWORD:-Passw0rd!Lab}
ANA_PASSWORD=${ANA_PASSWORD:-Passw0rd!Ana}

# Not ready until the keytab below is in place (a restart with an old marker would let the server start too early).
rm -f /shared/dc-ready

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
    echo "lab dc: provisioning $REALM (first start; this takes a while)"
    rm -f /etc/samba/smb.conf
    # The internal DNS answers for example.test and passes everything else to Docker's resolver, so the DC still finds the other containers.
    samba-tool domain provision --server-role=dc --use-rfc2307 --dns-backend=SAMBA_INTERNAL \
        --realm="$REALM" --domain="$DOMAIN" --host-name=dc --adminpass="$ADMIN_PASSWORD" \
        --option="dns forwarder=127.0.0.11"
    echo "lab dc: creating the account ana and the computer account waydesk with $SPN"
    samba-tool user create ana "$ANA_PASSWORD" --given-name=Ana --surname=Test
    samba-tool computer create waydesk --service-principal-name="$SPN"
    # A computer account made this way has no usable key until it gets a password (a real machine sets one when it joins), and it may be
    # disabled; the KDC issues no ticket for a disabled service. The password itself is never needed again: the keytab carries the keys.
    MACHINE_PASSWORD="$(head -c 30 /dev/urandom | base64 | tr -d '/+=')Aa1!"
    samba-tool user setpassword 'waydesk$' --newpassword="$MACHINE_PASSWORD"
    samba-tool user enable 'waydesk$'
    # AES only on the account (msDS-SupportedEncryptionTypes 24 = AES128 + AES256), so that the keytab never carries an RC4 key: waydesk-server
    # skips RC4 entries, and Windows clients are told not to ask for them. Samba 4.22 exports AES keys without this on a fresh domain; the
    # attribute pins it. The change is attempted, not required: the aes256 check below is what decides.
    ldbmodify -H /var/lib/samba/private/sam.ldb <<LDIF || echo "lab dc: could not set msDS-SupportedEncryptionTypes on the computer account; going on" >&2
dn: CN=waydesk,CN=Computers,DC=example,DC=test
changetype: modify
replace: msDS-SupportedEncryptionTypes
msDS-SupportedEncryptionTypes: 24
LDIF
fi

# The provisioned krb5.conf is the one samba expects on its own machine (the Samba wiki: copy it, do not link it).
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

# exportkeytab appends to an existing file, so the keytab is written fresh each start; the server runs as root and reads it through the
# volume, hence 0640 root:root (what the package wants on a real machine is root:waydesk 0640).
rm -f "$KEYTAB" "$KEYTAB.tmp"
samba-tool domain exportkeytab "$KEYTAB.tmp" --principal="$SPN"
chmod 640 "$KEYTAB.tmp"
mv "$KEYTAB.tmp" "$KEYTAB"
echo "lab dc: the keytab $KEYTAB holds"
klist -ket "$KEYTAB"
if ! klist -ket "$KEYTAB" | grep -q aes256-cts-hmac-sha1-96; then
    echo "lab dc: the keytab has no aes256-cts-hmac-sha1-96 key for $SPN; waydesk-server completes a login with AES256 only" >&2
    exit 1
fi
touch /shared/dc-ready

echo "lab dc: starting samba"
# --no-process-group: samba is PID 1 here and cannot leave the group it is in; --debug-stdout puts its log where docker compose logs shows it.
exec /usr/sbin/samba --foreground --no-process-group --debug-stdout -d "${SAMBA_DEBUG:-1}"
