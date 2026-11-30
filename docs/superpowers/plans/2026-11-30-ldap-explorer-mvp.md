# Rust LDAP Directory Explorer (MVP) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A single-binary, server-rendered web app that direct-binds to an LDAP server and lets an administrator browse, search, inspect, create, modify, rename/move and delete entries.

**Architecture:** Axum + Tokio HTTP server. Each web session owns one authenticated `ldap3::Ldap` handle behind a `tokio::sync::Mutex` (serializes operations). Sessions live in an in-memory store keyed by a random 256-bit ID. Askama templates are compiled into the binary; CSS and a small vanilla-JS file are embedded with `include_str!`. Pure logic (DN/filter handling, diffing, error mapping, view models) lives in plain functions with unit tests; LDAP I/O is tested against a throwaway OpenLDAP container.

**Tech Stack:** Rust 1.98, axum 0.8, tokio 1, ldap3 0.12 (no TLS features), askama 0.16, clap 4 (env feature), getrandom, secrecy 0.10, tracing / tracing-subscriber, thiserror 2.

**Spec:** `docs/spec.md`

## Global Constraints

- Single executable; no Node.js, no SPA framework, no external static-asset directory at runtime.
- Generic LDAP only: never hardcode `cn=Directory Manager`, `uid`, `ou`, `cn` or vendor object classes as the tree model.
- Transport: `ldap://` only. `ldaps://` URLs are rejected with "TLS is not supported in this release".
- Direct simple bind with the exact DN entered; no anonymous lookup, no service bind.
- Password never in cookies, URLs, logs, error messages, env vars or the binary.
- Cookie: `HttpOnly; SameSite=Strict; Path=/` (no `Secure`, plain HTTP).
- Defaults: `APP_HOST=127.0.0.1`, `APP_PORT=8080`, `APP_LOG_LEVEL=info`, `SESSION_IDLE_TIMEOUT_MINUTES=30`, `SESSION_ABSOLUTE_TIMEOUT_HOURS=8`, `LDAP_CONNECT_TIMEOUT_SECONDS=5`, `LDAP_OPERATION_TIMEOUT_SECONDS=15`, `LDAP_SEARCH_SIZE_LIMIT=500`, `LDAP_SEARCH_TIME_LIMIT_SECONDS=15`; optional `DEFAULT_LDAP_URL`, `DEFAULT_BASE_DN` only prefill the form.
- Non-loopback `APP_HOST` refuses to start unless `APP_ALLOW_REMOTE=true` (explicit deployment configuration).
- CSRF token on every state-changing POST (except `/connect`, which creates the session; it is protected by `SameSite=Strict` + Origin check).
- All LDAP values and diagnostics are untrusted: Askama auto-escaping stays on; no `|safe` on LDAP data.
- No database; nothing about the directory is persisted.
- Never retry a write automatically.

## Review Focus

1. **DNs with escaped commas / special characters** (`cn=Smith\, John,ou=people,...`) — tree labels, parent computation, rename preview and delete must treat `\,` as part of the value. Test: `dn::tests::split_respects_escaped_comma` (Task 3).
2. **Attribute values containing HTML/script** (`description: <script>alert(1)</script>`) — must render escaped in entry view, tree and search results. Test: `web::entry::tests::entry_view_escapes_html` (Task 7).
3. **LDAP connection dropped mid-session** (server restart, idle disconnect) — user sees "LDAP connection lost — please log in again", session is invalidated, not a 500. Test: `error::tests::io_errors_map_to_connection_lost` (Task 2) + session invalidation in `require_session` (Task 6).
4. **Search/tree hitting size limit (rc 4) or a server-imposed admin limit** — results shown with a "results may be truncated" banner, not an error page. Test: `ldap::search::tests::size_limit_is_truncation_not_error` (Task 5).
5. **Empty / whitespace-only form fields and values with surrounding spaces** in create/modify forms — blank lines ignored, values trimmed of trailing `\r`, an attribute textarea emptied means "remove attribute". Test: `mutate::tests::diff_ignores_blank_lines_and_cr` (Task 9).

---

## File Structure

```text
Cargo.toml
src/main.rs                 # parse config, init tracing, bind listener, spawn session sweeper
src/lib.rs                  # pub mod declarations; build_app(state) -> Router (tests use it)
src/config.rs               # Config (clap Parser, env), validate_bind()
src/error.rs                # AppError, ldap result-code mapping, sanitize()
src/state.rs                # AppState { config, sessions, auth }
src/assets.rs               # embedded app.css / app.js handlers
src/session/mod.rs          # Session, SessionId, PendingOp
src/session/store.rs        # SessionStore (create/get/touch/remove/sweep)
src/ldap/mod.rs             # re-exports
src/ldap/dn.rs              # DN split/validate/parent/rdn/label, attr-name validation
src/ldap/filter.rs          # SimpleFilter -> escaped filter string
src/ldap/connection.rs      # LdapUrl validation, connect(), Authenticator trait, DirectBind
src/ldap/discovery.rs       # RootDse read, resolve_base()
src/ldap/search.rs          # children(), search(), SearchOutcome{entries,truncated}
src/ldap/entry.rs           # read_entry() -> EntryData (user/op/binary attrs), node_kind()
src/ldap/mutations.rs       # add/modify/modify_dn/delete wrappers, has_children()
src/web/mod.rs              # router assembly, security-header + origin middleware
src/web/middleware.rs       # SessionCtx extractor (require_session), csrf check, cookie parse
src/web/handlers/auth.rs    # GET /, POST /connect, POST /logout, POST /base
src/web/handlers/tree.rs    # GET /explorer, GET /tree/children
src/web/handlers/entry.rs   # GET /entry, GET /entry/binary
src/web/handlers/search.rs  # GET /search
src/web/handlers/mutation.rs# create / modify / rename / delete (form, preview, confirm)
src/web/view.rs             # view models: EntryView, AttrView, TreeNodeView, mask rules
src/mutate.rs               # pure: diff_attributes(), parse_values(), new_dn(), is_root()
templates/base.html, login.html, explorer.html, search.html, choose_base.html, message.html
templates/partials/tree_node.html, entry_details.html, alerts.html
templates/forms/entry_create.html, entry_edit.html, entry_rename.html, entry_delete.html, confirm_modify.html
static/app.css, static/app.js
tests/http.rs               # router-level tests without LDAP
tests/ldap_integration.rs   # gated on LDAP_TEST_URL; full Appendix-B workflow
scripts/openldap-test.sh    # start throwaway OpenLDAP container + seed data
Dockerfile, README.md
```

---

### Task 1: Skeleton, configuration, embedded assets, health check

**Files:** Create `Cargo.toml`, `src/main.rs`, `src/lib.rs`, `src/config.rs`, `src/state.rs` (stub), `src/assets.rs`, `src/web/mod.rs`, `templates/base.html`, `static/app.css`, `static/app.js`, `tests/http.rs`

**Interfaces:**
- Produces: `config::Config` (fields: `host: IpAddr, port: u16, log_level: String, allow_remote: bool, session_idle_timeout_minutes: u64, session_absolute_timeout_hours: u64, ldap_connect_timeout_seconds: u64, ldap_operation_timeout_seconds: u64, ldap_search_size_limit: i32, ldap_search_time_limit_seconds: i32, default_ldap_url: Option<String>, default_base_dn: Option<String>`), `Config::validate_bind(&self) -> Result<(), String>`, `lib::build_app(state: AppState) -> axum::Router`.
- Security headers on every response: `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. Body limit 256 KiB (`DefaultBodyLimit::max`).

- [ ] **Step 1: Tests** — `config::tests::defaults_match_spec` (parse `[]` → values above), `config::tests::non_loopback_requires_allow_remote` (`0.0.0.0` without flag → Err; with → Ok), `tests/http.rs::healthz_ok` (GET `/healthz` → 200 body `ok`), `tests/http.rs::css_is_embedded` (GET `/static/app.css` → 200, `text/css`), `tests/http.rs::security_headers_present`.
- [ ] **Step 2:** `cargo test` → fails (missing items).
- [ ] **Step 3:** Implement. Config via `#[derive(clap::Parser)]` with `#[arg(long, env = "APP_HOST", default_value = "127.0.0.1")]` etc.
- [ ] **Step 4:** `cargo test` → pass; `cargo build --release` produces `target/release/ldap-explorer`.
- [ ] **Step 5:** Commit `feat: project skeleton with config, embedded assets, healthz`.

### Task 2: Error model and LDAP result-code mapping

**Files:** Create `src/error.rs`

**Interfaces:**
- Produces: `enum AppError { InvalidInput(String), Ldap { code: u32, message: &'static str, diagnostic: String }, ConnectionLost, SessionExpired, Csrf, NotFound, Internal }`; `AppError::from_ldap(e: ldap3::LdapError) -> AppError`; `AppError::from_result(r: &ldap3::LdapResult) -> AppError`; `fn ldap_code_message(code: u32) -> &'static str`; `fn sanitize(diag: &str) -> String` (strip control chars, cap 500 chars); `impl IntoResponse` rendering `message.html` with status 400/401/403/502 — never a Rust error string for `Internal`.
- Code map (minimum): 1 operationsError, 3 time limit exceeded, 4 size limit exceeded, 11 admin limit exceeded, 16 noSuchAttribute, 17 undefinedAttributeType, 19 constraintViolation, 20 attributeOrValueExists, 21 invalidAttributeSyntax, 32 "No such object (entry or base DN not found)", 34 "Invalid DN syntax", 48 inappropriateAuthentication, 49 "Invalid credentials", 50 "Insufficient access rights", 53 unwillingToPerform, 64 "Naming violation", 65 "Object class violation (missing required attribute or disallowed attribute)", 66 "Not allowed on non-leaf entry", 67 notAllowedOnRDN, 68 "Entry already exists", 69 objectClassModsProhibited, 71 affectsMultipleDSAs, 80 other.
- `LdapError::Io`/`EndOfStream`/`OpSend`/`ResultRecv` → `ConnectionLost`; `FilterParsing` → `InvalidInput("Invalid search filter")`; `Timeout` → `Ldap{code:85,"Operation timed out"}`; `UrlParsing` → `InvalidInput("Invalid LDAP URL")`; DNS failure on connect → `InvalidInput("Could not resolve or reach the LDAP host")`.

- [ ] Tests: `maps_49_to_invalid_credentials`, `maps_66_to_non_leaf`, `io_errors_map_to_connection_lost`, `filter_parse_error_is_invalid_filter`, `sanitize_strips_control_chars_and_truncates`.
- [ ] Fail → implement → pass → commit `feat: error model with LDAP result-code mapping`.

### Task 3: DN, filter and attribute-name helpers (pure)

**Files:** Create `src/ldap/dn.rs`, `src/ldap/filter.rs`, `src/ldap/mod.rs`

**Interfaces:**
- `dn::split_rdns(dn: &str) -> Result<Vec<String>, AppError>` — splits on unescaped `,`, honours `\,`, `\+`, `\\`, `\xx` hex escapes and `"`-quoted values; each RDN must contain `attr=value` with a valid attr name; empty DN → `Ok(vec![])` (Root DSE).
- `dn::validate_dn(dn: &str) -> Result<String, AppError>` (returns trimmed DN; error `InvalidInput("Invalid DN syntax: …")`).
- `dn::parent(dn: &str) -> Option<String>`, `dn::rdn(dn: &str) -> Option<String>`, `dn::label(dn: &str) -> String` (value part of the first RDN, unescaped, for tree labels; falls back to full RDN).
- `dn::is_valid_attr_name(s: &str) -> bool` — descriptor `[A-Za-z][A-Za-z0-9-]*` (with optional `;options`) or numeric OID.
- `dn::eq_ignore_case(a, b) -> bool` — compares normalized (lowercased, whitespace around `=`/`,` trimmed) DNs.
- `filter::SimpleMatch { Equals, StartsWith, Contains }`; `filter::build_simple(attr: &str, m: SimpleMatch, value: &str) -> Result<String, AppError>` using `ldap3::ldap_escape`.

- [ ] Tests: `split_respects_escaped_comma` (`cn=Smith\, John,ou=people,dc=x` → 3 RDNs, `label` = `Smith, John`, `parent` = `ou=people,dc=x`), `validate_rejects_missing_equals`, `validate_rejects_trailing_comma`, `empty_dn_is_root`, `attr_name_accepts_oid_and_options`, `build_simple_escapes_specials` (`Contains` with `a*b(c)` → `(cn=*a\2ab\28c\29*)`), `build_simple_rejects_bad_attr`.
- [ ] Fail → implement → pass → commit `feat: DN and filter helpers`.

### Task 4: Session store

**Files:** Create `src/session/mod.rs`, `src/session/store.rs`

**Interfaces:**
- `SessionId(String)` — 32 random bytes from `getrandom`, hex-encoded; `Debug` prints `SessionId(<redacted>)`.
- `Session { id, ldap: tokio::sync::Mutex<Option<ldap3::Ldap>>, url: String, bind_dn: String, host: String, naming_contexts: Vec<String>, base_dn: std::sync::RwLock<Option<String>>, csrf: String, created: Instant, last_seen: Mutex<Instant>, paged_supported: bool, pending: Mutex<Option<(String, PendingOp)>> }`.
- `PendingOp { Modify{dn, mods: Vec<ModSpec>}, Rename{dn, new_rdn, new_parent: Option<String>, delete_old: bool}, Delete{dn} }` where `ModSpec { op: ModKind(Add|Delete|Replace), attr: String, values: Vec<String> }` (defined in `src/mutate.rs`, Task 9; Task 4 declares the enum with these exact shapes).
- `SessionStore::new(idle: Duration, absolute: Duration)`; `insert(session: Session) -> Arc<Session>`; `get(id: &str, now: Instant) -> Option<Arc<Session>>` (returns None and removes if idle/absolute expired; else updates `last_seen`); `remove(id: &str) -> Option<Arc<Session>>`; `sweep(now: Instant) -> Vec<Arc<Session>>` (expired sessions, caller unbinds them).
- `Session::close(&self)` — takes the `Ldap` out of the mutex and calls `unbind()` (errors ignored).
- `fn new_token() -> String` (same randomness, used for CSRF + pending-op tokens); `fn ct_eq(a: &str, b: &str) -> bool`.

- [ ] Tests (use a session built with `ldap: None`): `ids_are_unique_and_64_hex`, `get_expires_after_idle`, `get_expires_after_absolute_even_if_active`, `sweep_returns_expired`, `debug_redacts_id`.
- [ ] Fail → implement → pass → commit `feat: in-memory session store with idle/absolute timeouts`.

### Task 5: LDAP connection, direct bind, Root DSE discovery, search primitives

**Files:** Create `src/ldap/connection.rs`, `src/ldap/discovery.rs`, `src/ldap/search.rs`, `scripts/openldap-test.sh`, `tests/ldap_integration.rs`

**Interfaces:**
- `connection::validate_url(url: &str) -> Result<(String /*normalized*/, String /*host:port*/), AppError>` — scheme must be `ldap`; `ldaps` → `InvalidInput("TLS (ldaps://) is not supported in this release; use ldap://")`; host required; default port 389.
- `connection::LdapLimits { connect_timeout: Duration, op_timeout: Duration, size_limit: i32, time_limit: i32 }` (from Config).
- `#[async_trait-free] trait Authenticator: Send + Sync { fn authenticate<'a>(&'a self, req: &'a LoginRequest) -> BoxFuture<'a, Result<ldap3::Ldap, AppError>>; }` and `struct DirectBind { limits: LdapLimits }` implementing it: connect with `LdapConnSettings::set_conn_timeout`, `ldap3::drive!`, `simple_bind(dn, pw).await` with op timeout, `.success()`. `LoginRequest { url: String, bind_dn: String, password: secrecy::SecretString, base_dn: Option<String> }`. Empty password rejected before bind (prevents unauthenticated-bind success).
- `discovery::RootDse { naming_contexts: Vec<String>, default_naming_context: Option<String>, supported_controls: Vec<String>, vendor: Option<String> }`; `read_root_dse(ldap: &mut Ldap, limits) -> RootDse` (never errors: denial → empty); `resolve_base(user: Option<&str>, dse: &RootDse) -> Option<String>` (user > defaultNamingContext > first namingContext > None).
- `search::SearchOutcome { entries: Vec<ldap3::SearchEntry>, truncated: bool }`; `search::run(ldap, limits, base, scope, filter, attrs: &[&str], paged: bool) -> Result<SearchOutcome, AppError>` — rc 0 ok; rc 4/11 → `truncated=true`; with `paged`, use `ldap3::adapters::PagedResults` (page 200) and stop at `size_limit`, setting `truncated` if more remained; `search::children(ldap, limits, dn, paged)` = one-level, `(objectClass=*)`, attrs `["objectClass","hasSubordinates","numSubordinates"]`.
- Paged support detected via control OID `1.2.840.113556.1.4.319` in `supported_controls`.

- [ ] Tests: unit `validate_url_rejects_ldaps`, `validate_url_requires_host`, `validate_url_default_port`, `resolve_base_prefers_user_then_default_then_first`, `size_limit_is_truncation_not_error` (helper `classify_rc(rc) -> Result<bool, …>`). Integration (skipped unless `LDAP_TEST_URL` set): `bind_with_bad_password_fails_49`, `root_dse_lists_naming_context`, `children_of_base_lists_people_ou`.
- [ ] `scripts/openldap-test.sh` starts `bitnami/openldap` (or equivalent) on `127.0.0.1:1389` with a throwaway admin password, base `dc=example,dc=org`, seeds `ou=people`, `ou=groups`, a few users, one group, one `ou=test`.
- [ ] Fail → implement → pass (unit + integration against container) → commit `feat: LDAP direct bind, Root DSE discovery, search`.

### Task 6: Login / logout / session middleware / base selection

**Files:** Create `src/web/middleware.rs`, `src/web/handlers/auth.rs`, `templates/login.html`, `templates/choose_base.html`, `templates/message.html`, `templates/partials/alerts.html`; modify `src/state.rs`, `src/web/mod.rs`

**Interfaces:**
- `AppState { config: Arc<Config>, sessions: Arc<SessionStore>, auth: Arc<dyn Authenticator>, limits: LdapLimits }` (`Clone`). Tests inject a fake `Authenticator`.
- `SessionCtx(Arc<Session>)` extractor: reads cookie `ldapx_sid`; missing/expired → redirect `303 /` (HTMX/fragment requests: 401 with "Session expired — please log in again"). Handlers that get `AppError::ConnectionLost` remove the session.
- `fn check_csrf(session: &Session, token: &str) -> Result<(), AppError>`; every mutating form has hidden `csrf`.
- Origin check middleware for POST: if `Origin` header present and its host ≠ request `Host` → 403.
- `GET /`: session valid → redirect `/explorer`; else login form prefilled with `default_ldap_url`/`default_base_dn`; password field `type=password autocomplete=off`, never prefilled.
- `POST /connect` (form `url, bind_dn, password, base_dn`): validate → authenticate → read Root DSE → create session → `Set-Cookie: ldapx_sid=…; HttpOnly; SameSite=Strict; Path=/` → 303 `/explorer`, or `/choose-base` when no base resolved. Failure re-renders login with error, status 401/400, URL/DN kept, password blank, no cookie set.
- `GET /choose-base` + `POST /base` (csrf, `base_dn`): list naming contexts as choices plus free text; validate DN; store in `session.base_dn`. The explorer header also offers this switch.
- `POST /logout` (csrf): remove session, `close()`, clear cookie (`Max-Age=0`), 303 `/`.
- Logging: `tracing` spans log method + path only; never bodies, cookies or query strings of `/connect`.

- [ ] HTTP tests (fake authenticator): `login_page_prefills_defaults_not_password`, `protected_routes_redirect_without_session` (`/explorer`, `/entry?dn=x`, `/search` → 303 `/`), `failed_bind_sets_no_cookie`, `successful_connect_sets_strict_httponly_cookie`, `logout_without_csrf_is_rejected`, `logout_invalidates_session`, `cross_origin_post_rejected`.
- [ ] Fail → implement → pass → commit `feat: direct-bind login, sessions, logout, CSRF`.

### Task 7: Explorer page, lazy tree and entry details

**Files:** Create `src/ldap/entry.rs`, `src/web/view.rs`, `src/web/handlers/tree.rs`, `src/web/handlers/entry.rs`, `templates/explorer.html`, `templates/partials/tree_node.html`, `templates/partials/entry_details.html`; fill `static/app.js`, `static/app.css`

**Interfaces:**
- `entry::EntryData { dn, user: Vec<(String, Vec<String>)>, operational: Vec<(String, Vec<String>)>, binary: Vec<(String, Vec<Vec<u8>>)> }`; `entry::read_entry(ldap, limits, dn) -> Result<EntryData, AppError>` — base search with `["*"]` then `["+"]` (operational = names in the second result not present in the first); attributes sorted, `objectClass` first.
- `entry::NodeKind { OrgUnit, Container, User, Group, Other }`; `entry::node_kind(object_classes: &[String]) -> NodeKind` — case-insensitive hint table: organizationalUnit → OrgUnit; organization, domain, dcObject, container, builtinDomain → Container; person, organizationalPerson, inetOrgPerson, user, posixAccount → User; groupOfNames, groupOfUniqueNames, group, posixGroup, groupOfURLs → Group.
- `view::is_password_attr(name) -> bool` — `userPassword`, `unicodePwd`, `authPassword`, `sambaNTPassword`, `sambaLMPassword` (case-insensitive) → values shown as `•••••• (hidden)`.
- `view::EntryView::from(data: &EntryData) -> EntryView` — `AttrView { name, values: Vec<String>, masked: bool, binary: Vec<BinaryView{index, size, hex_preview /*first 32 bytes*/}> }`.
- `view::TreeNodeView { dn, label, kind_class: &'static str, has_children: Option<bool> }` from `hasSubordinates`/`numSubordinates` when returned (None = unknown → show expander).
- Routes: `GET /explorer?dn=` (full page: header with host, bind DN, current base, switch-base link, logout form; left tree root = base; main pane = entry details for `dn` or base); `GET /tree/children?dn=` (HTML fragment `<ul>` of nodes, truncated notice, refresh button); `GET /entry?dn=` (full explorer page; with header `X-Fragment: 1` returns details partial only); `GET /entry/binary?dn=&attr=&i=` (download, `Content-Type: application/octet-stream`, `Content-Disposition: attachment`).
- Entry details show "Attributes not listed were not returned by the server (absent, or not readable with the current bind)." and action links Edit, Rename / Move, Delete, Create child.
- `app.js`: click on `.tree-toggle` fetches `/tree/children?dn=` with `X-Fragment: 1`, inserts fragment, toggles; click on `.tree-label` fetches entry fragment into `#entry-pane` and `history.pushState` to `/explorer?dn=`; refresh button re-fetches. Without JS, links still work (full-page navigation). No inline scripts (CSP).

- [ ] Tests: `node_kind_hints` (inetOrgPerson→User, groupOfUniqueNames→Group, dcObject→Container, unknown→Other), `password_values_masked`, `binary_preview_hex_and_size`, `entry_view_escapes_html` (render details template with value `<script>x</script>` → output contains `&lt;script&gt;`), integration `read_entry_splits_operational` and `explorer_flow_lists_children` (HTTP with real DirectBind).
- [ ] Fail → implement → pass → commit `feat: explorer page, lazy tree, entry details`.

### Task 8: Search

**Files:** Create `src/web/handlers/search.rs`, `templates/search.html`

**Interfaces:**
- `GET /search?base=&scope=base|one|sub&mode=simple|filter&attr=&match=equals|starts|contains&value=&filter=&limit=` — no params → form only. `attr` offered from a datalist `uid, cn, sn, mail, givenName, displayName, sAMAccountName` but any valid attr name accepted. `limit` clamped to `1..=LDAP_SEARCH_SIZE_LIMIT`. Raw filter validated by ldap3 parse (error → "Invalid search filter"); filter must be wrapped in parentheses, auto-wrapped if not.
- Results table: DN (link to `/explorer?dn=`), kind hint, the matched/naming attribute; banner when `truncated`: "Results may have been truncated (limit N or server limit reached)."
- Attributes requested: `["objectClass", "cn", "uid", "mail", "sn"]` hint attrs only (not hardcoded as model; missing is fine).

- [ ] Tests: unit `scope_parse` and `limit_clamped`; integration `search_subtree_finds_user`, `search_base_scope_returns_one`, `invalid_filter_shows_error`.
- [ ] Fail → implement → pass → commit `feat: LDAP search with scopes, limits, paging`.

### Task 9: Write operations — create, modify, rename/move, delete

**Files:** Create `src/mutate.rs`, `src/ldap/mutations.rs`, `src/web/handlers/mutation.rs`, `templates/forms/entry_create.html`, `entry_edit.html`, `confirm_modify.html`, `entry_rename.html`, `entry_delete.html`

**Interfaces (pure, `src/mutate.rs`):**
- `parse_values(text: &str) -> Vec<String>` — one value per line, strip trailing `\r`, drop empty/whitespace-only lines, dedupe preserving order.
- `enum ModKind { Add, Delete, Replace }`, `struct ModSpec { op, attr, values }`.
- `diff_attributes(before: &[(String, Vec<String>)], edited: &[EditedAttr]) -> Vec<ModSpec>` where `EditedAttr { name, values: Vec<String>, replace: bool }`: attr absent before → `Add`; edited empty → `Delete(attr, [])`; `replace` and changed → `Replace`; otherwise `Delete(removed)` then `Add(added)`; unchanged → nothing. Attribute names compared case-insensitively; password and binary attributes are never in `edited`.
- `new_dn(dn: &str, new_rdn: &str, new_parent: Option<&str>) -> Result<String, AppError>`.
- `is_protected_root(dn: &str, naming_contexts: &[String], base: Option<&str>) -> bool`.
- `parse_create(dn, object_classes_text, rows: Vec<(attr, values_text)>) -> Result<(String, Vec<(String, Vec<String>)>), AppError>` — validates DN + attr names, requires ≥1 objectClass, merges duplicate attr rows; does not add RDN attribute or any other attribute automatically.

**Interfaces (LDAP, `src/ldap/mutations.rs`):** `add(ldap, limits, dn, attrs)`, `modify(ldap, limits, dn, &[ModSpec])`, `modify_dn(ldap, limits, dn, new_rdn, delete_old, new_parent: Option<&str>)`, `delete(ldap, limits, dn)`, `has_children(ldap, limits, dn) -> Result<bool, AppError>` (one-level, sizelimit 1, attrs `["1.1"]`). Each returns `Result<(), AppError>` via `AppError::from_result` on non-zero rc. No retries.

**Routes (all POST require csrf):**
- `GET /entries/new?parent=` form (DN prefilled `<rdn>,parent`, objectClass textarea, dynamic attribute rows — add-row via JS, plus 5 static empty rows for no-JS); `POST /entries` → add → redirect `/explorer?dn=<new>&msg=created` (explorer shows flash and refreshes parent node by loading it expanded).
- `GET /entry/edit?dn=` form: one textarea per editable attribute + replace checkbox + new-attribute rows; masked/binary attrs listed read-only. `POST /entry/modify` with `step=preview` → compute mods against a fresh read, store `PendingOp::Modify` with token, render `confirm_modify.html` (table: attribute, operation, before values, after values); `step=confirm&token=` → execute stored op, clear pending, redirect to entry with success flash. Empty diff → "No changes".
- `GET /entry/rename?dn=` form (new RDN, new parent, delete-old-RDN checkbox default on); `POST /entry/rename` preview shows old DN → resulting DN + warning "Changing an entry's DN can break references to it elsewhere (group memberships, application configuration, ForgeRock AM settings, etc.)."; confirm executes, redirect to new DN, tree reload of old and new parents (explorer page reloads tree from base, expanding path to new DN).
- `GET /entry/delete?dn=` confirmation page showing full DN, requires typing/ticking confirm; refuses up-front if `is_protected_root` or `has_children` ("This entry has child entries. Delete or move them first; recursive deletion is not supported."). `POST /entry/delete` re-checks both, deletes, redirects to parent. Server rc 66 also yields the non-leaf message.

- [ ] Unit tests: `diff_add_new_attr`, `diff_remove_values_and_add_values`, `diff_replace_when_flagged`, `diff_empty_means_delete_attr`, `diff_ignores_blank_lines_and_cr`, `diff_case_insensitive_names`, `new_dn_rename_only`, `new_dn_move`, `new_dn_rejects_bad_rdn`, `protected_root_matches_case_insensitively`, `parse_create_requires_object_class`.
- [ ] HTTP tests (fake auth): `modify_confirm_without_preview_token_rejected`, `mutations_require_csrf`.
- [ ] Integration (Appendix B): `create_modify_rename_delete_roundtrip` under `ou=test`; `delete_non_leaf_blocked`; `delete_naming_context_root_blocked`; `add_missing_required_attr_surfaces_65`.
- [ ] Fail → implement → pass → commit `feat: create, modify, rename/move, leaf delete with confirmations`.

### Task 10: Packaging and docs

**Files:** Create `Dockerfile` (multi-stage: `rust:1-slim` build → `gcr.io/distroless/cc` runtime, `APP_HOST=0.0.0.0 APP_ALLOW_REMOTE=true` set explicitly in image with comment), `README.md` (run, config table, security limitations from spec §13), `.gitignore`.

- [ ] `cargo build --release`; copy binary to an empty temp dir and run it there → `/healthz` ok and `/static/app.css` served (proves no runtime asset dir).
- [ ] `docker build` and run container → `/healthz` ok.
- [ ] `cargo clippy --all-targets -- -D warnings` and full `cargo test` (with OpenLDAP container) pass.
- [ ] Commit `chore: Dockerfile and README`.
