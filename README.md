# KeyVault

A local-first, zero-server password manager that runs as an installable web app (PWA) on phones and computers, with **FIDO2 security key** unlock.

## Security design
| Layer | Choice |
|---|---|
| Vault encryption | AES-256-GCM using a random 256-bit data key, with a fresh IV on every save |
| Master password | PBKDF2-SHA-256, 600,000 iterations, random salt, then HKDF |
| Security key | WebAuthn **PRF** extension (CTAP2 `hmac-secret`): the key computes a secret that never leaves it without your PIN or fingerprint |
| Unlock modes | password · key + PIN · key + PIN + password · recovery code (125-bit) |
| Tamper protection | every wrapped key and the data blob are authenticated (GCM AAD); unlock settings are bound inside the encrypted payload |
| Other | no network calls, strict CSP, no third-party code, auto-lock, clipboard auto-clear after 30 s |

Your data never leaves the device unless you export it. Backups are the encrypted vault file.

## Importing a list (Excel, CSV, notes)

**Settings → Import from Excel / notes** brings in a whole list at once:

- **Excel (.xlsx):** every visible sheet is read. With several sheets, each sheet's name becomes a group.
- **CSV** from Excel, Google Sheets, Chrome, Bitwarden, 1Password or LastPass.
- **Pasted cells:** copy a range in Excel or Google Sheets and paste it.
- **Notes written one value per line:** name, username, password (or just name and password), with a blank line between entries, or with no blank lines at all.
- **Notes**, such as blocks of `user: …` / `password: …` lines, or one entry per line like `Router | admin | pass`.

The app guesses what each column holds (name, username/ID, password, website, IP, notes, group, or remote IDs such as AnyDesk), shows a preview, and skips entries that are already in the vault. Everything is read in the browser and nothing is uploaded. Delete the original unencrypted file afterwards.

## Same name used more than once

When two or more password entries share a name (ignoring capitals and spaces), a notice appears above the list. **Review** shows each set side by side. **Combine into one** keeps one entry and adds the others' IDs (with their own password when it differs), websites, IP addresses and notes into it. **Keep separate** hides that set on this device. Saving an entry with a name that already exists offers the same choice.

## Notes & scripts

The **Notes & scripts** tab stores commands, scripts, config snippets and free-text notes. Each note has a title, an optional type (PowerShell, Bash, SQL…), a group, and monospace content with one-tap copy. Notes are stored inside the same encrypted vault, so they sync with Google Drive and are included in backups. They are left out of CSV exports.

## Hosting (required for phone access and security keys)
Browsers only allow WebAuthn on **HTTPS**. Host these files on any static HTTPS host. GitHub Pages is free:
1. Create a GitHub repo and push this folder.
2. Repo → Settings → Pages → Deploy from branch → `main` / root.
3. Open `https://<you>.github.io/<repo>/` on each device and choose **Install app** or **Add to Home Screen**.

Use the **same URL on every device**. Security key registrations are tied to the domain.

## Compatible security keys and browsers
- Keys: YubiKey 5 series, Google Titan (2023+), SoloKey 2, Nitrokey 3, Feitian ePass FIDO2, or any FIDO2 key with `hmac-secret`. FIDO U2F-only keys (Security Key by Yubico v1 and older) **won't work**.
- Desktop: Chrome, Edge and Brave 116+ (USB/NFC); Firefox 135+; Safari 18+.
- Android: Chrome with USB-C or NFC keys.
- iPhone/iPad: iOS 18+ supports PRF. Support for external keys over NFC or USB-C depends on the iOS version, so test it first. If it doesn't work, keep a password unlock on that device.

## Google Drive sync (recommended)
Settings → **Turn on Google Drive sync**. The vault syncs automatically between your devices: on unlock, after every change, and when you tap the cloud button. The newest edit of each entry wins, and deletions sync too.
- The app uses the `drive.appdata` permission: a **hidden, private app folder**. It can't see any of your other Drive files.
- Only the **encrypted** vault is uploaded. Google can't read your passwords.
- Google sign-in lasts about 1 hour per session. After that, tap **Sync** in the banner to reconnect.
- On a new device, choose **Restore from Google Drive** on the first screen.

### One-time setup: Google Client ID
1. Go to https://console.cloud.google.com/ and create a project (e.g. "KeyVault").
2. **APIs & Services → Library**: enable **Google Drive API**.
3. **Google Auth Platform** (OAuth consent screen):
   - Branding: app name "KeyVault" plus your email.
   - Audience: **External**, then add your Gmail address under **Test users**.
   - Data access: add the scope `https://www.googleapis.com/auth/drive.appdata`.
4. **Clients → Create client → Web application**:
   - Authorized JavaScript origins: `https://it-fadzly.github.io`
   - Authorized redirect URIs: `https://it-fadzly.github.io/PW-Manager/`
5. Copy the **Client ID** into `config.js` (`googleClientId: '....apps.googleusercontent.com'`). It's public, not a secret.

Because the app stays in "Testing" mode, Google shows a "Google hasn't verified this app" screen. That's expected for a personal app: click **Continue**.

### Save to Google Drive (visible copy)

**Settings → Manual backup → Save to Google Drive** puts a dated, encrypted backup (`keyvault-backup-YYYY-MM-DD.json`) in a normal **KeyVault backups** folder in My Drive, which you can see, download or move. Saving again on the same day replaces that day's file. This uses the `drive.file` scope, so the app can only see files it created itself. To restore, download a file from that folder and choose **Restore backup** in the app.

## Other backup options
- **Share backup**: send the encrypted file to Drive, email and so on, through the share menu.
- **Auto-backup to a folder** (Chrome/Edge on a computer): save every change to a file in a synced folder.
- **Reminder**: a banner appears when changes haven't been backed up for 3 days.

**Lost every device?** On any browser, open the app, choose **Restore from Google Drive** (or restore a backup file), and unlock with your password, security key or recovery code.

## Recommendations
- Register **two** security keys, and keep one somewhere safe.
- Write the recovery code on paper.
- Export a backup regularly. iOS may clear website storage that isn't installed to the home screen.
