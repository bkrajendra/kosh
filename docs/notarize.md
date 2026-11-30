# Signing and notarizing a macOS app (Tauri + GitHub Actions)

Apple silicon Macs refuse to launch arm64 apps that are not signed. Apps that are signed but not notarized open only after a Gatekeeper warning. To get an app that opens with no warning, sign it with a **Developer ID Application** certificate and have Apple **notarize** it. The Tauri bundler does both during `tauri build`, as long as the right environment variables are set. The release workflow passes them through from GitHub secrets.

You do the Apple-side setup **once per developer account**. You add the secrets **once per repository**; the script at the end does that for you.

---

## What you need

- A paid Apple Developer Program membership.
- The **Account Holder** role on the account. Only the Account Holder can create Developer ID certificates.
- A Mac with Keychain Access and the GitHub CLI (`gh auth login`).

---

## One-time setup (per Apple developer account)

### 1. Create a certificate signing request (CSR)

1. Open **Keychain Access**.
2. Choose **Keychain Access → Certificate Assistant → Request a Certificate From a Certificate Authority…**
3. Fill in the form:
   - **User Email Address:** your Apple ID email.
   - **Common Name:** your name or company.
   - **CA Email Address:** leave it empty.
4. Choose **Saved to disk**, then **Continue**. This saves a `.certSigningRequest` file and creates the private key in your login keychain.

### 2. Create the Developer ID Application certificate

1. Go to https://developer.apple.com/account/resources/certificates/list and click **+**.
2. Choose **Developer ID Application**, not "Apple Development" or "Mac App Distribution". Then click **Continue**.
3. If you're asked for a profile type, choose **G2 Sub-CA**.
4. Upload the CSR from step 1, then **Download** the `.cer` file.
5. Double-click the `.cer` file to install it into the **login** keychain.

Check that it's installed:

```sh
security find-identity -v -p codesigning
#  1) ABCDEF…  "Developer ID Application: Your Name (TEAMID1234)"
```

The quoted text is your **signing identity**. The part in brackets is your **Team ID**.

> If the identity doesn't appear, the Apple intermediate certificate is missing. Install **Developer ID – G2** from https://www.apple.com/certificateauthority/ and run the command again.

The certificate is valid for 5 years, and you can have at most 5 Developer ID certificates. Reuse this one for all your apps.

### 3. Export the certificate as `.p12`

1. In **Keychain Access → login → My Certificates**, find "Developer ID Application: …".
2. Expand it and check that it has a private key under it. Without the private key the export is useless.
3. Right-click the certificate → **Export…** → choose the **.p12** format.
4. Set a strong export password.
5. Store the `.p12` and its password somewhere safe, such as your password manager. Don't commit the `.p12` to git.

### 4. Create an app-specific password (for notarization)

1. Go to https://account.apple.com → **Sign-In and Security → App-Specific Passwords**.
2. Generate one and label it, for example "GitHub notarization". It looks like `abcd-efgh-ijkl-mnop`.

### 5. Find your Team ID

You'll find it at https://developer.apple.com/account → **Membership details → Team ID**. It's also the bracketed part of the signing identity from step 2.

---

## Per repository: add the secrets

The release workflow (`.github/workflows/release.yml`) reads these GitHub Actions secrets:

| Secret | Value |
|---|---|
| `APPLE_CERTIFICATE` | The `.p12` encoded as base64 on a single line: `base64 -i DeveloperID.p12 \| tr -d '\n'` |
| `APPLE_CERTIFICATE_PASSWORD` | The `.p12` export password |
| `APPLE_SIGNING_IDENTITY` | `Developer ID Application: Your Name (TEAMID1234)` |
| `APPLE_ID` | Your Apple ID email |
| `APPLE_PASSWORD` | The app-specific password (not your Apple ID password) |
| `APPLE_TEAM_ID` | `TEAMID1234` |

There are two ways to add them.

- **Quick way:** use [`scripts/apple-secrets.sh`](../scripts/apple-secrets.sh) (see [Automation](#automation-for-the-next-app)).
- **By hand:** go to GitHub → repository → **Settings → Secrets and variables → Actions → New repository secret**, or run:

  ```sh
  base64 -i DeveloperID.p12 | tr -d '\n' | gh secret set APPLE_CERTIFICATE -R owner/repo
  gh secret set APPLE_CERTIFICATE_PASSWORD -R owner/repo   # prompts for the value
  gh secret set APPLE_SIGNING_IDENTITY -R owner/repo
  gh secret set APPLE_ID -R owner/repo
  gh secret set APPLE_PASSWORD -R owner/repo
  gh secret set APPLE_TEAM_ID -R owner/repo
  ```

If a secret is missing, the workflow doesn't fail: it prints a warning and falls back.

- Without `APPLE_CERTIFICATE`, the app is ad-hoc signed and Gatekeeper warns.
- Without `APPLE_ID`, the app is signed but not notarized.

---

## Release

To publish a release:

1. Bump `version` in the root `Cargo.toml`.
2. Push to `main`.

In the macOS build logs you should see:

- the certificate being imported into a temporary keychain;
- `Signing with identity "Developer ID Application: …"`;
- `Notarizing …`, then `Notarization succeeded`, then `Stapling …`.

Notarization usually takes 1–5 minutes. It occasionally takes longer when Apple's service is slow.

## Verify a downloaded build

Install the app from the `.dmg`, then run:

```sh
codesign -dv --verbose=4 /Applications/Kosh.app 2>&1 | grep -E "Authority|TeamIdentifier|Runtime"
#   Authority=Developer ID Application: Your Name (TEAMID1234)
#   Runtime Version=…            (hardened runtime is on)
spctl -a -vvv -t exec /Applications/Kosh.app
#   accepted  source=Notarized Developer ID
xcrun stapler validate /Applications/Kosh.app
#   The validate action worked!
```

If you see `source=Notarized Developer ID`, the app opens without a warning on any Mac.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| "Kosh is damaged and can't be opened" on Apple silicon | The app isn't signed at all. Check that `APPLE_CERTIFICATE` is set, or at least that `bundle.macOS.signingIdentity` is `"-"` (ad-hoc). As a stop-gap: `xattr -cr /Applications/Kosh.app`. |
| "Apple cannot check it for malicious software" | The app is signed but not notarized. Set `APPLE_ID`, `APPLE_PASSWORD` and `APPLE_TEAM_ID`. |
| `security: SecKeychainItemImport: … wrong password` | `APPLE_CERTIFICATE_PASSWORD` doesn't match the `.p12`. |
| `errSecInternalComponent` while signing | The `.p12` has no private key. Export it again from **My Certificates** with the key included. |
| Notarization status `Invalid` | Run `xcrun notarytool log <submission-id> --apple-id … --team-id … --password …` to read Apple's reasons. Usually an unsigned nested binary or the hardened runtime is off. Tauri enables the hardened runtime by default. |
| `HTTP 401` from notarytool | Wrong app-specific password, or `APPLE_ID` / `APPLE_TEAM_ID` mismatch. Generate a new app-specific password. |
| Identity "not trusted" in Keychain | Install the Developer ID G2 intermediate certificate (see step 2). |

---

## Alternative: App Store Connect API key (better for teams and many apps)

Instead of `APPLE_ID` / `APPLE_PASSWORD`, notarization can use an API key that isn't tied to one person's Apple ID.

1. Go to https://appstoreconnect.apple.com → **Users and Access → Integrations → App Store Connect API → Team Keys → +**.
2. Give the key the **Developer** role, then download the `.p8` file. You can only download it once.
3. Tauri reads these variables:
   - `APPLE_API_ISSUER`: the Issuer ID.
   - `APPLE_API_KEY`: the Key ID.
   - `APPLE_API_KEY_PATH`: the path to the `.p8` file.
4. In CI, store the `.p8` contents as a secret. Write it to a file in a workflow step before the build, and set `APPLE_API_KEY_PATH` to that file.

---

## Automation for the next app

1. **Save your Apple values once, in your Mac's Keychain:**

   ```sh
   scripts/apple-secrets.sh save ~/path/DeveloperID.p12
   ```

   It asks for the `.p12` password, your Apple ID and the app-specific password. It finds the signing identity and Team ID by itself. Everything is stored in your login keychain under the service `github-ci-apple-signing`, never in a file.

2. **For every new repository, run one command:**

   ```sh
   scripts/apple-secrets.sh push owner/new-repo
   ```

   `scripts/apple-secrets.sh check` lists which values are saved, without showing them.

3. **Reuse the workflow.** Copy `.github/workflows/release.yml` and `src-tauri/tauri.updater.conf.json` into the new repository, and change the package name in the "Read version" step. Everything else in the workflow is generic.

   If you build several apps, consider a **reusable workflow**: keep `release.yml` in one repository with `on: workflow_call`, and have each app call it with `uses: owner/ci/.github/workflows/release.yml@main` and `secrets: inherit`.

4. **Move the repositories into a GitHub organization (optional).** Organization secrets are set once and shared with every repository, so step 2 disappears. Personal accounts have no account-wide Actions secrets.

5. **Use a new updater key for each app** (auto-update):

   ```sh
   npx @tauri-apps/cli signer generate --ci -w ~/.tauri/<app>-updater.key
   ```

   - Put the `.pub` contents in `plugins.updater.pubkey` in `tauri.conf.json`.
   - Run `gh secret set TAURI_SIGNING_PRIVATE_KEY -R owner/repo < ~/.tauri/<app>-updater.key`.
   - Back up the private key. If you lose it, installed copies can't be updated.
