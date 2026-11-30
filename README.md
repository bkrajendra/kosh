# Kosh - Rust based Directory Explorer and Manager

A browser-based LDAP directory explorer in a single Rust binary. An administrator binds directly with a DN and password, then browses, searches, inspects, creates, modifies, renames/moves and deletes entries. It uses generic LDAP operations only, with no vendor-specific schema.

HTML templates, CSS, JavaScript and icons are compiled into the executable. There is no Node.js, no frontend build, no database, and no runtime asset directory.

## Run

```sh
cargo build --release
./target/release/kosh            # http://127.0.0.1:8080
```

Open the page, then enter the LDAP URL (`ldap://host:port`), the bind DN, the password and, optionally, a base DN. If you leave the base DN empty, it is discovered from the Root DSE (`defaultNamingContext`, then `namingContexts`). If the server reports nothing, you are asked to enter one.

## Configuration

Environment variables, or the matching `--kebab-case` command-line options (`--help` lists them).

| Variable | Default | Notes |
|---|---|---|
| `APP_HOST` | `127.0.0.1` | Non-loopback addresses also need `APP_ALLOW_REMOTE=true` |
| `APP_PORT` | `8080` | |
| `APP_ALLOW_REMOTE` | `false` | Explicit opt-in to listen beyond localhost |
| `APP_LOG_LEVEL` | `info` | `tracing` filter syntax |
| `SESSION_IDLE_TIMEOUT_MINUTES` | `30` | |
| `SESSION_ABSOLUTE_TIMEOUT_HOURS` | `8` | |
| `LDAP_CONNECT_TIMEOUT_SECONDS` | `5` | |
| `LDAP_OPERATION_TIMEOUT_SECONDS` | `15` | |
| `LDAP_SEARCH_SIZE_LIMIT` | `500` | Tree and search result cap |
| `LDAP_SEARCH_TIME_LIMIT_SECONDS` | `15` | Sent to the server with each search |
| `DEFAULT_LDAP_URL` | — | Pre-fills the login form only |
| `DEFAULT_BASE_DN` | — | Pre-fills the login form only |

The bind password is never configurable. It is typed at login, held only by the LDAP connection, and never written to cookies, logs or URLs.

## Docker

```sh
docker build -t kosh .
docker run --rm -p 127.0.0.1:8080:8080 kosh
```

Inside the container the app listens on `0.0.0.0` with `APP_ALLOW_REMOTE=true`, which is set explicitly in the image. Publish the port on localhost or a trusted network only.

## Desktop app

`src-tauri/` wraps the same server in a native window (Tauri 2). The app runs the server in-process on a random loopback port and opens it in the system WebView; the page gets no native API access.

```sh
npx @tauri-apps/cli icon src-tauri/app-icon.png -o src-tauri/icons   # once
npx @tauri-apps/cli build
```

## Releases

The version lives once, in `[workspace.package]` of the root `Cargo.toml`. On every push to `main`, `.github/workflows/release.yml` runs the tests and, if tag `v<version>` does not exist yet, builds the desktop app for macOS (one universal app for Apple silicon and Intel), Linux (x64, ARM64) and Windows x64, then publishes a GitHub release with that tag. To release, bump the version and push.

### Auto-update and signing

The desktop app checks `latest.json` on the newest GitHub release at startup and offers to install a newer version; **Settings → Updates** does the same on demand. Update bundles are verified against the public key in `src-tauri/tauri.conf.json`.

Repository secrets used by the release workflow (each feature is skipped, with a warning, when its secrets are missing):

| Secret | Purpose |
|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | Contents of the updater private key (`~/.tauri/kosh-updater.key`). Required for auto-update. Keep a backup: losing it means installed apps can no longer verify updates. |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Its password (empty if none). |
| `APPLE_CERTIFICATE` | Base64 of your *Developer ID Application* certificate exported as `.p12`. |
| `APPLE_CERTIFICATE_PASSWORD` | The `.p12` export password. |
| `APPLE_SIGNING_IDENTITY` | e.g. `Developer ID Application: Your Name (TEAMID)`. |
| `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` | Notarization: Apple ID email, an app-specific password, and your team ID. |

Without the Apple secrets, macOS builds are ad-hoc signed: they open after *right-click → Open* or *System Settings → Privacy & Security → Open Anyway*.

## Security limitations of this release

- Plain `ldap://` and plain HTTP: bind credentials cross the network unencrypted. Run the app on localhost or an isolated administration network only. Never expose it to the internet.
- Sessions are in memory with an opaque random ID in an `HttpOnly; SameSite=Strict` cookie. There is no `Secure` flag because there is no TLS.
- State-changing forms are protected by per-session CSRF tokens plus an Origin check. Modify and rename/move go through a preview step with a single-use, server-side confirmation token. Delete requires explicit confirmation, works on leaf entries only, and refuses naming-context roots.
- Password attributes are never displayed or written. Password workflows are deferred.
- Add TLS (browser→app and app→LDAP), secure cookies and an audit trail before broader deployment.

## Development

```sh
cargo test                                   # unit + HTTP tests
eval "$(scripts/openldap-test.sh)"           # throwaway OpenLDAP on 127.0.0.1:1389
cargo test                                   # now also runs tests/ldap_integration.rs
docker rm -f kosh-test-ldap
```

The integration suite runs the spec's Appendix B workflow end to end through the web routes: log in, browse, search, then create, modify, rename/move and delete an entry under `ou=test`.

Icons are a subset of [Font Awesome Free](https://fontawesome.com) 7.3.1 (icons CC BY 4.0). They are built into `static/icons.svg` by `scripts/build-icons.py`.
