# Rust LDAP Directory Explorer

**Product specification**  
**Status:** Initial implementation specification (MVP)  
**Version:** 1.0  
**Date:** 26 November 2026

## 1. Purpose

Build a minimal, browser-based LDAP directory explorer using Rust. The application must be distributable as a **single executable binary**, with its HTML templates, CSS, JavaScript (if any), and other static assets embedded in that binary.

The first release is an administrator-oriented explorer. An administrator enters the LDAP server address and performs a **direct LDAP simple bind** with a manager-level DN and password. The application then allows the administrator to browse, search, inspect, create, modify, rename, and delete directory entries.

The implementation must use generic LDAP protocol operations rather than depending on a particular LDAP vendor or directory schema.

## 2. Confirmed product decisions

| Area | Decision |
|---|---|
| Implementation language | Rust |
| Distribution | Single binary; no Node.js runtime or separate frontend deployment |
| UI | Server-rendered HTML and CSS; no React, Angular, Vue, or SPA framework |
| UI interaction | Native HTML forms, with optional HTMX for partial page updates; no React |
| Web framework | Axum + Tokio |
| LDAP client | `ldap3` crate |
| HTML templates | Askama or an equivalent compile-time Rust template engine |
| LDAP compatibility | Generic LDAP; do not hardcode Sun DS or Active Directory attributes |
| Initial authentication | Direct bind using the DN and password entered on the login page |
| Initial administrator | Directory Manager account for the current Sun Directory Server |
| Read support | Required |
| Write support | Required in the initial release |
| LDAP transport security | TLS/LDAPS/StartTLS are out of scope for this initial stage; use `ldap://` |
| Persistence | No application database required for the initial release |
| Later authentication mode | LDAP end-user authentication may be added in a later release |

## 3. Target environment and connection example

The current target directory is Sun Directory Server used alongside ForgeRock AM.

Example connection details for local configuration or initial testing:

```text
LDAP URL:  ldap://10.1.27.18:1389
Bind DN:   cn=Directory Manager
Base DN:   ou=people,dc=confluxsys,dc=com
```

These are example values for the current environment, not application constants.

**Important:** `cn=Directory Manager` is a Sun Directory Server manager identity. It is not a universal LDAP administrator DN and must not be hardcoded. The login page must accept any bind DN. For Microsoft Active Directory, OpenLDAP, 389 Directory Server, or another LDAP server, the administrator enters the bind identity appropriate to that server.

The configured Base DN from the existing ForgeRock connection (`ou=people,dc=confluxsys,dc=com`) may only expose that subtree. To explore the complete naming context, the application must support Root DSE naming-context discovery and allow the administrator to select or enter a broader Base DN.

## 4. Goals

1. Connect to an LDAP server using a configurable LDAP URL.
2. Authenticate using the supplied bind DN and password directly against LDAP.
3. Discover available naming contexts when the server permits Root DSE reads.
4. Browse directory entries hierarchically using lazy loading.
5. Inspect entry DNs, object classes, attributes, and multi-valued attributes.
6. Search entries using LDAP filters and common search fields.
7. Create, modify, rename/move, and delete entries.
8. Present clear LDAP errors and avoid silently swallowing server-side failures.
9. Keep the application generic and portable across common LDAP implementations.
10. Package the server and frontend assets into one executable binary.

## 5. Non-goals for the initial release

- LDAP user self-service login or role-based access for ordinary users.
- Multiple saved connection profiles or a persistent connection catalogue.
- TLS, LDAPS, or StartTLS support in this release.
- SAML, OAuth2, OpenID Connect, or integration with ForgeRock AM for application login.
- Vendor-specific administration features and proprietary controls.
- Schema editing or directory-server configuration management.
- Bulk changes, recursive subtree deletion, or bulk import/export in the first MVP.
- Application database, audit database, or persistent user-management store.
- Multi-server replication monitoring or directory synchronization.

The architecture should not prevent these features being added later.

## 6. User experience and pages

### 6.1 Login / connect page

The initial page must provide these fields:

| Field | Required | Description |
|---|---:|---|
| LDAP URL | Yes | LDAP endpoint, e.g. `ldap://10.1.27.18:1389` |
| Bind DN | Yes | Full DN or bind identity accepted by the LDAP server, e.g. `cn=Directory Manager` |
| Password | Yes | Password for the supplied bind identity; password input must be masked |
| Base DN | No | Initial browse/search base. If omitted, attempt Root DSE naming-context discovery |

Expected flow:

1. User submits the connection details.
2. The backend validates the URL format and opens an LDAP connection.
3. The backend performs a simple bind using the supplied DN and password.
4. If authentication succeeds, the backend reads Root DSE metadata where permitted and resolves the initial browsing base.
5. The application creates a server-side session and redirects to the explorer.
6. If the bind fails, display a useful error without exposing the password or internal stack trace.

Do not use an anonymous lookup followed by a user lookup. The initial mode is a direct bind using the exact DN entered by the administrator.

### 6.2 Main explorer page

Use a three-area desktop layout:

- **Header:** application name, connected LDAP host, current bind DN, selected naming context, and logout action.
- **Left pane:** expandable directory tree.
- **Main pane:** selected entry details, attribute viewer, and entry actions.

A search panel should be accessible from the header or above the tree.

The UI must remain usable on a smaller screen. On narrow viewports, the tree and entry-detail pane may stack vertically.

### 6.3 Directory tree

- Start from the selected Base DN or a discovered naming context.
- Show child entries using LDAP one-level searches.
- Load children only when a node is expanded; do not fetch the complete directory at login.
- Distinguish organizational units, organizational containers, users, groups, and other entries using available object-class values. These labels are hints only and must not assume a vendor-specific schema.
- Show the RDN or a readable naming attribute as the node label, while retaining the full DN internally.
- Provide expand/collapse controls and a refresh action.
- Support entries that are not organizational units. Any LDAP entry may have child entries.
- Handle large child lists with a configurable result limit and, where supported, LDAP paged-results control.

### 6.4 Entry details

When an entry is selected, show:

- Full distinguished name (DN).
- Object classes.
- All readable attributes and their values.
- Multi-valued attributes as separate values.
- Binary attributes as a size/type indicator, with a safe download or hex/base64 inspection option where practical.
- Operational attributes separately from ordinary attributes when identifiable.
- An explicit indication when an attribute is not returned or is not readable; do not imply that an omitted attribute is empty.

Provide actions for **Edit**, **Rename / Move**, and **Delete**, subject to server permissions and safety checks.

### 6.5 Search

Support:

- Search by common attributes such as `uid`, `cn`, `sn`, and `mail`.
- Arbitrary LDAP filter input for administrators.
- Search base selection.
- Search scope: Base, One Level, and Subtree.
- A bounded result count and clear indication when results may have been truncated.
- Paging when supported by the LDAP server.
- Clicking a result opens the entry in the explorer.

Escape user-provided filter values correctly. Do not construct LDAP filters by unsafe string concatenation.

## 7. Read and write requirements

Write operations are required in the initial release. All write operations must be performed using the authenticated LDAP connection. The directory server remains the authority for schema validation and access control.

### 7.1 Create entry

- Accept a new entry DN.
- Allow selecting/adding one or more `objectClass` values.
- Render attribute inputs that support one or more values.
- Permit additional attributes not represented by a predefined form.
- Validate basic DN and attribute syntax before submitting.
- Submit an LDAP Add operation.
- Display the server result and refresh the parent tree node after success.
- Do not fabricate required attributes; surface schema/constraint errors returned by the directory.

### 7.2 Modify entry

- Display existing attributes and values.
- Add an attribute or add values to an existing multi-valued attribute.
- Replace an attribute's values.
- Remove selected values or remove an attribute, subject to LDAP rules.
- Submit changes using LDAP Modify operations.
- Show a before/after summary for the requested changes before confirmation.
- Refresh the selected entry after success.

### 7.3 Rename or move entry

- Support LDAP Modify DN (ModifyDN) to rename an RDN and/or move an entry to another parent DN.
- Show the resulting DN before confirmation.
- Clearly explain that changing an entry's DN can affect references or application configurations outside this tool.
- Refresh the old and new parent tree locations after success.
- If the server rejects the operation, display the LDAP result code and diagnostic message where safe.

### 7.4 Delete entry

- Support deletion of a single entry.
- Initial implementation must delete leaf entries only. If the server reports that the entry has children, refuse the operation and explain that child entries must be handled first.
- Require an explicit confirmation showing the full DN.
- Do not implement recursive subtree deletion in the initial release.
- Never allow deletion of the selected naming-context root from a casual one-click action. Require a separate explicit guard if root deletion is ever added.

### 7.5 Password attributes

The generic attribute editor may show `userPassword` if the bound account has permission to read it, but must not display password values in plaintext in the UI or logs. Password reset/change workflows are deferred until the application has a dedicated, carefully validated password-operation design. Do not assume every LDAP server stores or exposes passwords in the same way.

## 8. Authentication, sessions, and connection lifecycle

### 8.1 Initial direct-bind mode

- The login form accepts LDAP URL, bind DN, password, and optional Base DN.
- The backend connects to the specified LDAP endpoint and performs a simple bind using the supplied DN and password.
- The Directory Manager account is entered by the administrator; it is not embedded in configuration or source code.
- The authenticated identity and its LDAP permissions determine all readable and writable operations.
- Do not implement a separate service bind in this mode.

### 8.2 Session handling

- Use an opaque, unpredictable session ID in a cookie.
- Keep session state on the server; never put the LDAP password or bind credentials in the cookie.
- Cookie flags: `HttpOnly`, `SameSite=Strict` (or the strictest compatible setting), and `Path=/`.
- Because TLS is intentionally out of scope for this stage, the `Secure` cookie flag cannot be relied on for plain HTTP deployment. This is another reason to restrict access to a trusted network and plan TLS before broader deployment.
- Provide logout that closes the LDAP connection and invalidates the session.
- Apply an idle timeout and an absolute session timeout. Initial defaults: 30 minutes idle and 8 hours absolute, configurable.
- Do not log passwords, authorization headers, or session IDs.

### 8.3 LDAP connection lifecycle

- Associate an authenticated LDAP connection with each web session.
- Serialize operations on a single session connection if the LDAP client connection cannot safely process concurrent requests.
- Detect disconnected or unusable connections and return a clear session/connection error. The user may reconnect by logging in again.
- Do not silently retry a write operation after an uncertain network failure, as that could produce duplicate or ambiguous results.
- Close the LDAP connection on logout and session expiry.
- Set connection, operation, and search timeouts.

### 8.4 Future end-user authentication

Keep authentication behind an interface so a later release can add user-bind mode. That mode is not part of the initial implementation and must not complicate the initial direct-manager bind flow.

## 9. LDAP compatibility requirements

The application must use standard LDAP operations and avoid vendor-specific assumptions.

Required operations:

- Connect to an LDAP URL using `ldap://`.
- Simple bind with a user-supplied bind DN and password.
- Root DSE read where permitted.
- Base, one-level, and subtree search.
- Read attributes and object classes.
- Add, Modify, ModifyDN, and Delete.
- Result-code and diagnostic-message handling.

Compatibility targets for testing:

1. Sun Directory Server (current target).
2. OpenLDAP.
3. Microsoft Active Directory.
4. 389 Directory Server.

Generic LDAP does not mean identical behavior across all products. Schema, access-control policy, naming contexts, operational attributes, controls, and server-specific restrictions vary. The application must rely on server responses rather than hardcoded assumptions.

### Root DSE and Base DN behavior

- Attempt to read Root DSE attributes such as `namingContexts`, `defaultNamingContext`, `supportedLDAPVersion`, and `supportedControl` when available.
- Use `namingContexts` as the preferred source of browse roots when returned.
- Some servers may expose different Root DSE attributes or deny anonymous/root DSE access. Handle absent values gracefully.
- If the user supplies a Base DN, use it as the initial browse root.
- If no Base DN is supplied and no naming context can be discovered, ask the user to enter one rather than guessing.

## 10. Proposed Rust implementation

### 10.1 Dependencies

Use current stable releases compatible with the selected Rust toolchain. Pin versions in `Cargo.lock`.

| Concern | Proposed crate / approach |
|---|---|
| Async runtime | `tokio` |
| HTTP server | `axum` |
| LDAP client | `ldap3` |
| HTML templates | `askama` |
| Session store | In-memory server-side session store; use a reviewed session crate or a small well-tested implementation |
| Session ID randomness | `rand` or `getrandom` |
| Secret handling | `secrecy` and/or `zeroize` where practical |
| Request validation | Typed request structs and explicit validation |
| Static files | Embed CSS/JS using `include_str!`, `include_bytes!`, or `rust-embed` |
| Logging | `tracing` and `tracing-subscriber` with credential redaction |
| Configuration | Environment variables and command-line options |

The exact crate versions should be selected and verified during implementation; this document does not mandate unverified version numbers.

### 10.2 Frontend approach

- Server-rendered HTML using Askama templates.
- Handwritten CSS, preferably with a small design system of reusable layout, button, form, table, tree, and alert styles.
- Native JavaScript only when needed for small interactions such as tree toggles or confirmation dialogs.
- HTMX may be used for loading tree children and refreshing entry panels without a full page reload. It is optional; do not introduce a frontend framework or build-time Node.js dependency.
- Embed all frontend assets in the Rust binary.

### 10.3 Suggested project layout

```text
ldap-explorer/
├── Cargo.toml
├── Cargo.lock
├── src/
│   ├── main.rs
│   ├── config.rs
│   ├── state.rs
│   ├── web/
│   │   ├── mod.rs
│   │   ├── routes.rs
│   │   ├── handlers/
│   │   │   ├── auth.rs
│   │   │   ├── tree.rs
│   │   │   ├── entry.rs
│   │   │   ├── search.rs
│   │   │   └── mutation.rs
│   │   └── middleware.rs
│   ├── ldap/
│   │   ├── mod.rs
│   │   ├── connection.rs
│   │   ├── discovery.rs
│   │   ├── search.rs
│   │   ├── entry.rs
│   │   └── mutations.rs
│   ├── session/
│   │   ├── mod.rs
│   │   └── store.rs
│   └── error.rs
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── explorer.html
│   ├── partials/
│   │   ├── tree_node.html
│   │   ├── entry_details.html
│   │   └── alerts.html
│   └── forms/
│       ├── entry_create.html
│       └── entry_edit.html
└── static/
    └── app.css
```

The `templates/` and `static/` directories are source assets and must be embedded at compile time. They are not runtime dependencies after the binary is built.

## 11. Proposed routes

Routes may return full HTML pages or HTML fragments for HTMX requests. JSON endpoints are not required for the initial UI, but may be added where useful for testing.

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/` | Login page or explorer landing page |
| `POST` | `/connect` | Connect and direct-bind using submitted credentials |
| `POST` | `/logout` | Close LDAP connection and invalidate session |
| `GET` | `/explorer` | Main explorer page |
| `GET` | `/tree/children?dn=...` | Load one-level children for a tree node |
| `GET` | `/entry?dn=...` | Read and display an entry |
| `GET` | `/search` | Search form/results |
| `POST` | `/entries` | Create an entry |
| `POST` | `/entry/modify` | Modify attributes/values |
| `POST` | `/entry/rename` | Rename or move an entry |
| `POST` | `/entry/delete` | Delete a leaf entry |
| `GET` | `/healthz` | Process health check, without exposing LDAP credentials |

All routes other than login and health check must require a valid application session.

## 12. Configuration

Configuration must not require a YAML file or application database. Environment variables and command-line options are sufficient.

Suggested settings:

```text
APP_HOST=127.0.0.1
APP_PORT=8080
APP_LOG_LEVEL=info
SESSION_IDLE_TIMEOUT_MINUTES=30
SESSION_ABSOLUTE_TIMEOUT_HOURS=8
LDAP_CONNECT_TIMEOUT_SECONDS=5
LDAP_OPERATION_TIMEOUT_SECONDS=15
LDAP_SEARCH_SIZE_LIMIT=500
LDAP_SEARCH_TIME_LIMIT_SECONDS=15
```

Optional convenience defaults may be provided:

```text
DEFAULT_LDAP_URL=ldap://10.1.27.18:1389
DEFAULT_BASE_DN=ou=people,dc=confluxsys,dc=com
```

These defaults may prepopulate the login form but must not automatically authenticate. **Do not put the Directory Manager password in environment variables, source code, a checked-in `.env` file, or the binary.** The administrator enters it at login.

The application should default to binding on `127.0.0.1`. Binding to `0.0.0.0` must require an explicit deployment configuration because the initial version uses unencrypted LDAP transport and may also be served over plain HTTP.

## 13. Security requirements and initial-stage limitations

TLS is explicitly deferred, but this does not make plain LDAP safe for untrusted networks. Simple-bind credentials are sent without LDAP transport encryption when using ordinary `ldap://` without StartTLS.

For this initial stage:

- Run only on localhost or a trusted, isolated administration network.
- Do not expose the application directly to the public internet.
- Do not bind to all interfaces by default.
- Do not log bind passwords or password-bearing request bodies.
- Do not include credentials in URLs, query strings, error messages, or browser storage.
- Use CSRF protection for state-changing forms.
- Escape output in HTML templates to prevent stored/reflected XSS through LDAP attribute values.
- Validate and safely encode DNs and LDAP filters; never trust submitted DN/filter text.
- Require confirmation for modify, rename, and delete operations.
- Keep session identifiers unpredictable and server-side.
- Enforce request size, search size, and operation time limits.
- Treat LDAP attribute values and server diagnostic messages as untrusted data.

Before broader deployment, add TLS for both browser-to-application and application-to-LDAP communication, secure cookie handling, stronger operational controls, and an audit trail.

## 14. Error handling

Provide human-readable messages for at least:

- Invalid LDAP URL.
- DNS or network connection failure.
- Bind/authentication failure.
- Invalid credentials versus insufficient permissions where the server makes that distinction.
- Base DN not found.
- No such object.
- Invalid DN syntax.
- Invalid search filter.
- Object-class violation or missing required attribute.
- Attribute/value constraint violation.
- Not allowed on non-leaf entry.
- Naming violation during rename/move.
- Size/time limit exceeded.
- Session expired or LDAP connection lost.

Show the LDAP result code and a sanitized diagnostic message when available. Never display Rust stack traces or secrets to the browser.

## 15. Acceptance criteria

The MVP is complete when all of the following are demonstrated against the current Sun Directory Server:

1. The application starts from one executable binary without Node.js, a frontend server, or an external static-assets directory.
2. The login page accepts `ldap://10.1.27.18:1389`, `cn=Directory Manager`, the corresponding password, and an optional Base DN.
3. A successful direct bind creates a session and opens the explorer.
4. A failed bind displays a useful error and does not create an authenticated session.
5. The application can discover Root DSE naming contexts when permitted, and can use a manually supplied Base DN when discovery is unavailable.
6. The tree lazily loads children and does not load the entire directory at login.
7. Selecting an entry displays its DN, object classes, and readable attributes, including multi-valued attributes.
8. Search works for Base, One Level, and Subtree scopes using a valid LDAP filter.
9. An administrator can create an entry that satisfies the server schema.
10. An administrator can add, replace, and remove attribute values on an existing entry.
11. An administrator can rename or move an entry where the server permits ModifyDN.
12. An administrator can delete a leaf entry after explicit confirmation.
13. Attempts to delete a non-leaf entry are blocked with a clear explanation.
14. LDAP errors are shown without exposing passwords, cookies, or internal stack traces.
15. Logout invalidates the session and closes its LDAP connection.
16. The application works without a database and stores no directory data persistently.

## 16. Suggested delivery phases

| Phase | Scope | Indicative effort |
|---|---|---:|
| 1. Skeleton | Cargo project, Axum, templates, embedded assets, configuration, single-binary build | 0.5–1 day |
| 2. Direct bind | Login form, LDAP connection, direct manager bind, sessions, logout | 1 day |
| 3. Read explorer | Root DSE discovery, lazy tree, entry details, search | 1.5–2 days |
| 4. Write operations | Add, modify, ModifyDN, safe leaf delete, confirmations | 1.5–2 days |
| 5. Hardening | Error handling, input/output safety, timeouts, tests, Docker packaging | 1–2 days |

Indicative total: **5.5–8 working days** for a usable implementation by one developer, assuming the LDAP server is reachable and test credentials/schema are available. This estimate includes read/write behavior and basic hardening; it is not a guarantee of production security certification.

## 17. Implementation guidance

Build the application in this order:

1. Establish one successful direct-bind connection to the current Sun Directory Server using `cn=Directory Manager`.
2. Read Root DSE and confirm the actual naming contexts.
3. Implement a one-level search and render the first tree node.
4. Implement entry details and subtree search.
5. Add create, modify, rename/move, and leaf-delete operations.
6. Package templates and CSS into the executable and verify the binary runs in a minimal container.
7. Test generic behavior against OpenLDAP and Active Directory after the current Sun DS workflow is stable.

Do not hardcode `uid`, `ou`, `cn`, `objectClass`, or any vendor-specific object classes as the only possible tree model. `objectClass` is a standard LDAP attribute, but the values and schema rules vary by directory. Treat `uid` and `cn` as configurable/searchable attributes, not universal identifiers.

---

## Appendix A: Initial login example

For the current environment, an administrator may enter:

```text
LDAP URL:  ldap://10.1.27.18:1389
Bind DN:   cn=Directory Manager
Password:  <entered interactively>
Base DN:   <select discovered naming context or enter a DN>
```

Do not assume `ou=people,dc=confluxsys,dc=com` is the root of the entire directory. It is the Base DN shown in the earlier configuration and may limit the tree to the people subtree.

## Appendix B: Definition of done for the first demo

The first useful demonstration should show this complete workflow:

1. Open the application in a browser.
2. Enter the LDAP URL, Directory Manager DN, and password.
3. Connect successfully.
4. Select the directory naming context.
5. Expand a few tree branches and open a user/group entry.
6. Search for an entry using an LDAP filter.
7. Create a test entry under a designated test OU.
8. Modify one attribute on the test entry.
9. Rename or move the test entry, where allowed.
10. Delete the test entry after confirmation.
11. Log out and verify the session is invalidated.
