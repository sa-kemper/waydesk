# The lab's client: Debian 13 with FreeRDP 3 (xfreerdp3, which does Kerberos through its own krb5 library and needs no display in
# authentication-only mode), the Kerberos tools for the checks before the connection, and netcat to wait for the server's port.
FROM debian:13
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends freerdp3-x11 krb5-user netcat-openbsd ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# After the packages: krb5-config writes an /etc/krb5.conf of its own when it is installed.
COPY client/krb5.conf /etc/krb5.conf
COPY client/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
