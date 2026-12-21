<div align="center">

<img src="static/logo.png" alt="Kosh logo" width="112" height="112">

# Kosh

**Rust based Directory Explorer and Manager**

Browse, search and edit LDAP directories from a native desktop app or a single self-hosted binary.

[![Release](https://github.com/bkrajendra/kosh/actions/workflows/release.yml/badge.svg)](https://github.com/bkrajendra/kosh/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/bkrajendra/kosh?label=latest)](https://github.com/bkrajendra/kosh/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/bkrajendra/kosh/total)](https://github.com/bkrajendra/kosh/releases)
[![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-informational)](https://github.com/bkrajendra/kosh/releases/latest)
[![Rust](https://img.shields.io/badge/rust-2024%20edition-orange?logo=rust)](https://www.rust-lang.org)
[![Tauri](https://img.shields.io/badge/tauri-2-24C8DB?logo=tauri)](https://tauri.app)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](Cargo.toml)

</div>

---

## Features

- **Connect:** bind directly with a DN and password. The base DN is discovered from the Root DSE.
- **Browse:** lazy-loading tree and entry details, with binary and operational attributes.
- **Search:** by attribute or with any LDAP filter, with history.
- **Edit:** create, modify (with a preview), rename/move, and delete leaf entries.
- **Desktop app:** light and dark themes, saved connections, and automatic updates.

## Download

Get the latest build from **[Releases](https://github.com/bkrajendra/kosh/releases/latest)**:

| Platform | File |
|---|---|
| macOS (Apple silicon and Intel) | `Kosh_<version>_universal.dmg` (signed and notarized) |
| Windows | `Kosh_<version>_x64-setup.exe` or `.msi` |
| Linux (x64 and ARM64) | `.AppImage`, `.deb` or `.rpm` |

Once installed, the app offers new versions automatically when it starts. On Linux this works for the AppImage only.

## Build and run the desktop app locally

Requires [Rust](https://rustup.rs) (stable), Node.js, and on Linux the [Tauri prerequisites](https://tauri.app/start/prerequisites/).

```sh
npx @tauri-apps/cli icon src-tauri/app-icon.png -o src-tauri/icons   # once, generates the app icons
npx @tauri-apps/cli build
```

The installers are written to `target/release/bundle/` (`macos/Kosh.app` and `dmg/` on macOS, `msi/` and `nsis/` on Windows, `appimage/`, `deb/` and `rpm/` on Linux). Run the app from there, for example on macOS:

```sh
open target/release/bundle/macos/Kosh.app
```

To run it without building installers: `npx @tauri-apps/cli dev`

## Release

To publish a release, bump `version` in the root `Cargo.toml` and push to `main`. CI then builds every platform and publishes the `v<version>` release. For signing setup, see [docs/notarize.md](docs/notarize.md).

## Security

This release uses plain `ldap://` and plain HTTP, so bind credentials are not encrypted. Use it on localhost or a trusted network only. Passwords are never stored, logged or put in URLs.

## License

MIT. Icons from [Font Awesome Free](https://fontawesome.com) (CC BY 4.0).
