#!/bin/sh
set -e
: "${LDAP_ROOT_PASSWORD:?set LDAP_ROOT_PASSWORD}"
mkdir -p /run/openldap /var/lib/openldap/openldap-data
sed "s|__ROOTPW__|$(slappasswd -s "$LDAP_ROOT_PASSWORD")|" /ldap/slapd.conf.tmpl > /etc/openldap/slapd.conf
if [ ! -f /var/lib/openldap/openldap-data/data.mdb ]; then
  slapadd -f /etc/openldap/slapd.conf -l /ldap/seed.ldif
fi
exec slapd -f /etc/openldap/slapd.conf -h "ldap://0.0.0.0:1389/" -d none
