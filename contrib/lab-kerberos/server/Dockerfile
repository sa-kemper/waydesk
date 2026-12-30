# The lab's waydesk-server: Debian 13 with the libraries the binary is linked against (libpam, libxkbcommon, libwayland-client, libva,
# libva-drm and libgbm: the crates pam, xkbcommon, wayland-sys, cros-libva and gbm-sys link them; TLS is rustls, so no libssl), the one
# it loads at run time (libopenh264, not needed for a login), the Kerberos PAM module and the Kerberos tools, and the binary the CI built
# (fetch-artifact.sh puts it in .artifact/; nothing is compiled here). sway, foot and pipewire are left out: no desktop is started here,
# the login is what is proved. ldd checks that nothing is missing.
FROM debian:13
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      libpam0g libpam-runtime libpam-modules libxkbcommon0 libwayland-client0 \
      libva2 libva-drm2 libgbm1 libopenh264-8 openssl adduser ca-certificates \
      libpam-krb5 krb5-user \
    && rm -rf /var/lib/apt/lists/*
# The groups the package makes, and ana: uid 1000 (pam_krb5 is told to look at accounts from 1000 up), a login shell that /etc/shells
# lists, in the login group, and no local password: the domain is the only way in, so a wrong PAM file fails closed.
RUN groupadd -r waydesk-users && groupadd -r waydesk-admins \
    && useradd -m -u 1000 -s /bin/bash -G waydesk-users ana \
    && adduser --system --group --no-create-home --home /nonexistent --shell /usr/sbin/nologin waydesk
COPY .artifact/waydesk-server /usr/local/bin/waydesk-server
RUN chmod 755 /usr/local/bin/waydesk-server && ! ldd /usr/local/bin/waydesk-server | grep 'not found'
# After the packages: krb5-config writes an /etc/krb5.conf of its own when it is installed.
COPY server/krb5.conf /etc/krb5.conf
COPY server/pam-waydesk-server /etc/pam.d/waydesk-server
COPY server/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
