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

## Backups & syncing phone ↔ laptop
- **Share backup** (Settings): opens your phone's or computer's share menu, so you can save the encrypted backup to Google Drive, email it to yourself, and so on.
- **Auto-backup to a folder** (Chrome/Edge on a computer): pick a file inside your Google Drive, OneDrive or Dropbox folder once, and every change is saved there automatically.
- **Reminder**: a banner appears when changes haven't been backed up for 3 days.
- On another device, open the backup and choose **Restore** (first time) or **Import / merge** (later). The newest edit of each entry wins, and deletions sync too.

**Lost every device?** On any browser, open the app, restore the backup from Drive or email, and unlock with your password, security key or recovery code.

## Recommendations
- Register **two** security keys, and keep one somewhere safe.
- Write the recovery code on paper.
- Export a backup regularly. iOS may clear website storage that isn't installed to the home screen.
