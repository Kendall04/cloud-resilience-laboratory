#!/bin/sh
set -eu
umask 077
bundle=/tmp/sql-detector-ca.pem
{
    cat /etc/pki/tls/certs/ca-bundle.crt
    printf '\n%s\n' "$SQL_DETECTOR_CA_PEM"
} > "$bundle"
export SSL_CERT_FILE="$bundle"
exec "$@"
