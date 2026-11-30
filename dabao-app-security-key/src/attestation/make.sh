#!/bin/bash
# Makes the attestation key and its self-signed certificate (cert.der, key.bin).
# They are in the repository on purpose: see ATTESTATION_CERT in src/u2f.rs.
# Running this again replaces them with a new pair.
set -e
cd "$(dirname "$0")"
tmp=$(mktemp -d)
openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/key.pem"
openssl req -new -x509 -key "$tmp/key.pem" -sha256 -days 10950 \
    -subj "/O=BlocksIndia/OU=Dabao security key/CN=Dabao U2F attestation (not secret, proves nothing)" \
    -outform DER -out cert.der
# the 32-byte private scalar
openssl ec -in "$tmp/key.pem" -outform DER 2>/dev/null | openssl asn1parse -inform DER \
    | awk -F: '/OCTET STRING/ {print $NF; exit}' | xxd -r -p > key.bin
[ "$(stat -c %s key.bin)" = 32 ] || { echo "unexpected key length"; exit 1; }
rm -rf "$tmp"
openssl x509 -inform DER -in cert.der -noout -subject -dates
