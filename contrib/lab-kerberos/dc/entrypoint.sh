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
    # Made this way the account is disabled and has no password, so no keys (samdb.newcomputer sets UF_ACCOUNTDISABLE unless
    # --prepare-oldjoin, which would give it the password "waydesk"). samba-tool's user commands take a computer account too (their
    # filter is objectClass=user, and a computer is one); setpassword also clears the disabled bit, enable is kept so that a change
    # there cannot leave the account disabled quietly. The password itself is never needed again: the keytab carries the keys.
    MACHINE_PASSWORD="$(head -c 30 /dev/urandom | base64 | tr -d '/+=')Aa1!"
    samba-tool user setpassword 'waydesk$' --newpassword="$MACHINE_PASSWORD"
    samba-tool user enable 'waydesk$'
    # AES only on the account (msDS-SupportedEncryptionTypes 24 = AES128 + AES256). Required, not optional: for an account without the
    # attribute Samba's KDC uses "kdc default domain supported enctypes", which defaults to arcfour-hmac-md5 plus AES session keys, so
    # the service ticket would be encrypted with the RC4 key, which waydesk-server does not use (the keytab's AES keys are exported
    # regardless; the attribute is what makes the KDC pick them). The object sits in CN=Computers, where computer create puts it.
    ldbmodify -H /var/lib/samba/private/sam.ldb <<LDIF || { echo "lab dc: could not set msDS-SupportedEncryptionTypes on the computer account; without it the KDC issues RC4 tickets" >&2; exit 1; }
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
# The flags of Debian's own samba-ad-dc.service (--foreground --no-process-group): with --foreground samba never daemonises, so its
# standard output stays open and --debug-stdout puts the log where docker compose logs shows it. -i would do the same but also end
# samba when its standard input closes.
exec /usr/sbin/samba --foreground --no-process-group --debug-stdout -d "${SAMBA_DEBUG:-1}"
