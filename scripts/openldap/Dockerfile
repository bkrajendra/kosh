# Throwaway OpenLDAP server for integration tests only. Never use in production.
FROM alpine:3.22
RUN apk add --no-cache openldap openldap-back-mdb openldap-clients
COPY slapd.conf.tmpl seed.ldif entrypoint.sh /ldap/
RUN chmod +x /ldap/entrypoint.sh
EXPOSE 1389
ENTRYPOINT ["/ldap/entrypoint.sh"]
