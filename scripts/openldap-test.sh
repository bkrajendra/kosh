#!/bin/sh
# Start a throwaway OpenLDAP container on 127.0.0.1:1389 for integration tests.
#   eval "$(scripts/openldap-test.sh)"   # exports LDAP_TEST_* variables
#   cargo test
#   docker rm -f kosh-test-ldap
set -e
cd "$(dirname "$0")/openldap"
NAME=kosh-test-ldap
PW="${LDAP_TEST_PASSWORD:-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')}"
docker build -q -t kosh-test-ldap . >/dev/null
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p 127.0.0.1:1389:1389 -e LDAP_ROOT_PASSWORD="$PW" kosh-test-ldap >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$NAME" ldapsearch -x -H ldap://127.0.0.1:1389 -b "" -s base >/dev/null 2>&1; then break; fi
  sleep 0.5
done
echo "export LDAP_TEST_URL=ldap://127.0.0.1:1389"
echo "export LDAP_TEST_BIND_DN='cn=admin,dc=example,dc=org'"
echo "export LDAP_TEST_PASSWORD='$PW'"
echo "export LDAP_TEST_BASE='dc=example,dc=org'"
