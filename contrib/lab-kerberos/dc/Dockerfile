# The lab's domain controller: Debian 13 with the distribution's Samba, provisioned by entrypoint.sh on the first start.
# samba-ad-provision holds the provisioning templates (only a Recommends of samba-ad-dc, so it has to be named here);
# krb5-user gives klist for the keytab check; ldb-tools gives ldbmodify for the encryption types of the computer account.
# The package's smb.conf would make provisioning refuse to run, and the krb5.conf the installer wrote gives way to the provisioned one.
FROM debian:13
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      samba samba-ad-dc samba-ad-provision samba-dsdb-modules winbind krb5-user ldb-tools \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/samba/smb.conf /etc/krb5.conf
COPY dc/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
