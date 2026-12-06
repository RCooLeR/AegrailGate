#!/bin/sh
# The endpoint owns its key. Test clients trust root.pem for individual requests.
set -eu
umask 077
cd /var/lib/aegrail-gate
if test -s leaf.key && test -s root.pem && test -s leaf.pem &&
   openssl x509 -in leaf.pem -noout -checkend 86400 >/dev/null &&
   openssl verify -CAfile root.pem -verify_hostname rcooler-dev.rcooler.local leaf.pem >/dev/null; then
    exit 0
fi
# The issuer key lives only in this one-shot container's memory-backed /tmp.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 31 \
    -subj '/CN=Aegrail Gate local test CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign' \
    -addext 'nameConstraints=critical,permitted;DNS:rcooler-dev.rcooler.local' \
    -keyout /tmp/issuer.key -out root.pem.next
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -subj '/CN=rcooler-dev.rcooler.local' \
    -keyout leaf.key.next -out /tmp/leaf.csr
cat > /tmp/leaf.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:rcooler-dev.rcooler.local
EOF
openssl x509 -req -in /tmp/leaf.csr -CA root.pem.next -CAkey /tmp/issuer.key \
    -days 30 -extfile /tmp/leaf.ext -out leaf.pem.next
mv leaf.key.next leaf.key
mv leaf.pem.next leaf.pem
mv root.pem.next root.pem
