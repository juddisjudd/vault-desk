<p align="center">
  <img src="assets/vault-desk.png" width="96" alt="VaultDesk icon">
</p>

<h1 align="center">VaultDesk</h1>

<p align="center">A native Windows app for your Vaultwarden or Bitwarden vault.</p>

<p align="center">
  <a href="https://github.com/juddisjudd/vault-desk/releases/latest"><img src="https://img.shields.io/github/v/release/juddisjudd/vault-desk?sort=semver&label=release" alt="Latest release"></a>
  <a href="https://github.com/juddisjudd/vault-desk/releases"><img src="https://img.shields.io/github/downloads/juddisjudd/vault-desk/total?label=downloads" alt="Total downloads"></a>
  <a href="https://github.com/juddisjudd/vault-desk/actions/workflows/ci.yml"><img src="https://github.com/juddisjudd/vault-desk/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/juddisjudd/vault-desk" alt="License: GPL-3.0"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2B-0078D6" alt="Platform: Windows 10 or later">
</p>

<p align="center"><img src="assets/screenshot.png" alt="VaultDesk showing a login item with a live verification code"></p>

## Install

1. Download `VaultDesk-<version>-setup-x64.exe` from the [latest release](https://github.com/juddisjudd/vault-desk/releases/latest).
2. Run it. It installs for your user account, so it needs no admin rights.
3. Open VaultDesk. Enter your server URL, email and master password.

The installer is not code-signed yet, so Windows SmartScreen may warn you. Click **More info**, then **Run anyway**.

VaultDesk updates itself. When a new version is out, a dot appears on the settings gear.

## What it does

- Logs in with your master password (PBKDF2 or Argon2id), with your organization's single sign-on (SSO), or by approving the login on another device. Two-step login works with an authenticator app, an email code, a YubiKey, a security key (FIDO2/WebAuthn) or Duo.
- Shows, searches, creates, clones, edits and deletes logins, cards, identities, secure notes and SSH keys, with folders, collections, favorites, archive and trash.
- Works with organizations: creates items in an organization's collections, moves personal items into an organization, and changes which collections an item is in.
- Selects several items with Ctrl+click or Shift+click, then moves, archives, trashes, restores or deletes them together.
- Follows your organization's policies. See [Organization policies](#organization-policies).
- Changes your master password, and lists the devices logged in to your account (**Settings → Account** and **Settings → Devices**).
- Works as your SSH agent, so ssh and Git can use the SSH keys in your vault. New SSH key items get a new Ed25519 key. See [SSH agent](#ssh-agent).
- Types a login into any app with a shortcut (Autotype). See [Autotype](#autotype).
- Shows live verification codes (TOTP) and keeps password history.
- Attaches files to items. Files are encrypted on your computer before they upload, up to 500 MB each.
- Shares text or a file through a Send: a link that stops working on a date you choose, after a number of opens, or when you turn it off. A Send can also need a password.
- Generates passwords, passphrases and usernames. Usernames can be a random word, a plus-addressed email or an address at your catch-all domain.
- Rates password strength as you type, and checks a password against known data breaches when you ask.
- Imports from Bitwarden, 1Password, LastPass, KeePass, Dashlane, Proton Pass and other password managers. Exports Bitwarden JSON and CSV files.
- Updates within seconds when an item changes on another device, through your server's notification service.
- Works offline from an encrypted copy on your computer.
- Keeps up to 5 accounts, on one server or several, and switches between them. See [Other ways to log in](#other-ways-to-log-in).
- Comes in 21 color themes, each in light and dark mode (**Settings → Appearance**).

Your vault is encrypted and decrypted on your computer, with the same protocol as the official Bitwarden apps.

Archive needs a server that supports it. Vaultwarden 1.37.5 does. On servers without it, the Archive view stays hidden.

The breach check uses [Have I Been Pwned](https://haveibeenpwned.com/Passwords). Only the first 5 characters of the password's SHA-1 hash leave your computer, never the password.

Sends:

- The link holds the key that decrypts the Send. Your server never sees that key, so it cannot read what you send.
- A Send is deleted from the server on its deletion date, at most 31 days after you create or edit it.
- Recipients open the link in a browser, so they must be able to reach your server's web vault. If your server is behind Cloudflare Access, recipients see its login page unless your Access policy lets them through.

Website icons come from your server, so your server can see which websites are in your vault. IP addresses and local names such as `nas.local` are never sent. Turn off **Show website icons** in Settings to stop this.

Quick unlock:

- Turn on **Unlock with PIN** in Settings to unlock with a PIN instead of your master password. By default VaultDesk still asks for your master password when it starts. After 5 wrong PINs, it asks for your master password.
- A PIN is easier to guess than a master password. If you turn off "Ask for master password when VaultDesk starts", anyone who can sign in to your Windows account only needs the PIN.
- Turn on **Unlock with Windows Hello** to unlock with your face, fingerprint or Windows Hello PIN. Your vault key is sealed with a key that only Windows Hello can use, kept in your PC's security chip when it has one.

Security defaults:

- The vault locks after 15 minutes without use, and when Windows or macOS locks or goes to sleep. Ctrl+L locks it right away.
- Copied passwords are kept out of Windows clipboard history and cloud clipboard, and are cleared after 30 seconds.
- VaultDesk is left out of screenshots, screen recordings and shared screens. Turn on **Allow screenshots and screen sharing** in Settings to change this.
- Windows denies other programs running as you the right to read or change VaultDesk's memory, and the right to remove this protection. They can still see that VaultDesk runs and close it. This stops simple memory-reading tools. It does not stop programs running as administrator, or malware that uses other tricks.
- When the vault locks, VaultDesk overwrites its keys and the decrypted items and Sends before it frees them. It does the same with your master password, PIN and file passwords once it has used them. Copies of text that was shown on screen can stay in freed memory until it is reused.

Shortcuts:

| Keys | Action |
| --- | --- |
| Ctrl+U, Ctrl+P, Ctrl+T | Copy the username, password or verification code of the open item |
| Ctrl+F | Search |
| Ctrl+N | New item, or new Send when Send is open |
| Ctrl+G | Generator for passwords, passphrases and usernames |
| F5 | Sync |
| Ctrl+L | Lock |

On macOS, use Cmd in place of Ctrl.

On Windows, VaultDesk can also sit in the system tray. Turn on **Close to tray**, **Start with Windows** and **Start in the tray** in Settings. Opening VaultDesk again brings the running window forward.

## Other ways to log in

**Log in with device.** Enter your email and click **Log in with device**. VaultDesk shows a phrase of five words. Approve the request in a Bitwarden app where you are logged in, such as the mobile app or the browser extension. First check that it shows the same phrase. This works only on a computer that has logged in to the account before, so log in once with your master password first.

**SSO.** Click **Log in with SSO**. On Bitwarden, enter your organization's SSO identifier first; Vaultwarden does not need one. Sign in in the browser that opens. The browser then returns you to VaultDesk through `http://localhost:8065` (or a free port up to 8070). Enter your master password to finish: SSO proves who you are, and the master password decrypts your vault. If your account has no master password yet, log in to the web vault once to set one.

**Security keys.** Click **Use security key**. Windows shows its own dialog, where you touch the key or use a phone.

**More than one account.** Click your email at the top of the sidebar, then click **Add account**. You can add up to 5 accounts, on the same server or on different servers. Pick an account in the same menu to switch to it. The menu shows which accounts are unlocked. An account you switch away from stays unlocked until the auto-lock time passes, Windows locks, or you click **Lock all** in the same menu. The lock button and Ctrl+L lock only the account you are looking at. The SSH agent and Autotype use the account you are looking at. Each account keeps its own PIN, Windows Hello and Cloudflare settings. Logging out removes only that account.

**Duo.** VaultDesk opens Duo in your browser. When you approve the login, Duo opens a `bitwarden://` link, and VaultDesk continues by itself. If the Bitwarden desktop app is installed, that link opens Bitwarden instead. In that case, copy the address of the last browser page and paste it into VaultDesk. On macOS, VaultDesk never takes the `bitwarden://` link, so always paste the address there. VaultDesk only supports the Duo Universal Prompt.

## Servers behind Cloudflare Access

Cloudflare Access shows a browser login page to every request, so desktop apps can't get through. A service token fixes this. Setup takes about 10 minutes.

1. In Cloudflare Zero Trust, go to **Access → Service credentials** and create a service token.
2. Open the Access application for your Vaultwarden host. Add a policy with the action **Service Auth** that includes the token.
3. In VaultDesk, click the shield icon in the server field. Paste the client ID and client secret.
4. Click **Test**. It says "Connected to Vaultwarden" when the token works.

VaultDesk opens the token fields by itself when it detects Cloudflare Access. It sends the token in the `CF-Access-Client-Id` and `CF-Access-Client-Secret` headers, and stores both in Windows Credential Manager.

## Import and export

Both are in **Settings → Import & export**.

| | Formats |
| --- | --- |
| Export | Encrypted JSON (password protected, the default), JSON, CSV (logins and notes only) |
| Import | Bitwarden JSON (plain, password protected or account restricted), Bitwarden CSV, password CSVs from Chrome, Edge, Brave or Firefox, and the exports listed below |

Export asks for your master password. **My vault** exports your personal items. Owners, admins and members whose role allows it can also export all items of an organization, with their collections. Import shows what it found before it uploads anything, then sends it all in one request.

### Import from another password manager

Export from the other app, then choose the file in VaultDesk. VaultDesk tells the format from the file, so you do not pick it.

| From | File to choose |
| --- | --- |
| Chrome, Brave | **Export passwords** in the browser's password manager settings (`chrome://password-manager/settings`) |
| Edge | **Export passwords** in Edge's password settings (`edge://wallet/passwords`) |
| Firefox | **Export Logins** in the menu of `about:logins` |
| 1Password | The `.1pux` export (1Password 8) |
| LastPass | The CSV export |
| KeePass 2 | **File → Export → KeePass XML (2.x)** |
| KeePassXC | The CSV export |
| Dashlane | The zip of CSV files, or one CSV from it |
| Proton Pass | The zip or JSON export without PGP encryption |
| NordPass, RoboForm | The CSV export |
| Enpass | The JSON export |
| Keeper | The JSON export, or the CSV export |
| Apple Passwords, Safari | The CSV export |

- Folders, groups and tags become folders. Nested ones keep their nesting.
- Cards, identities, secure notes and SSH keys become the matching item types where the source has them.
- Extra fields become custom fields. Fields the source marks secret become hidden fields.
- Items in the source's trash are skipped. Archived items are imported as normal items.
- Attachments are not imported.
- Android app logins from Chrome keep their app link, so Bitwarden's Android app can fill them.
- Most export files are not encrypted. Delete the file after the import: anyone who opens it can read your passwords.

VaultDesk reads browser passwords from the browser's export file, not from the browser's own files.

## SSH agent

VaultDesk can answer ssh and Git when they need an SSH key. The private keys stay in VaultDesk.

1. Open **Settings → SSH agent** and turn on **Use VaultDesk as your SSH agent**.
2. If Windows' own agent is running, VaultDesk says so. Open **Services**, stop **OpenSSH Authentication Agent** and set it to **Disabled**. Then turn the setting off and on again.
3. For Git for Windows, run this once: `git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe`. Git's own ssh does not use the Windows agent.
4. Run `ssh-add -l`. It lists the SSH keys in your vault.

When an app asks to use a key, VaultDesk shows which app, which key and what for: logging in to a server as a user, or signing a Git commit. Choose how often it asks: every time, once per key until VaultDesk locks, or never. Items that ask for your master password always ask.

If VaultDesk is locked, it opens and waits up to 2 minutes for you to unlock. Items in the trash or the archive are not offered. VaultDesk uses OpenSSH keys without a passphrase, in Ed25519, RSA or ECDSA. It does not make SHA-1 RSA signatures.

## Autotype

Autotype types a username and password into the app in front, such as a game launcher or a remote desktop login.

1. Open **Settings → Autotype** and turn on **Type logins with a shortcut**.
2. Click the username field in the other app.
3. Press **Ctrl+Shift+B**. VaultDesk types the username, then Tab, then the password.

VaultDesk picks the login whose name or website appears in the window title. For example, a login named "Steam" matches a window called "Steam Sign In". If no login or several logins match, VaultDesk asks which one to type.

- You can pick **Ctrl+Alt+A** or **Ctrl+Shift+Y** instead, and have VaultDesk press Enter at the end.
- If VaultDesk is locked, it opens so you can unlock. Then press the shortcut again.
- VaultDesk stops typing if another window comes to the front.
- Items that ask for your master password, and items in the trash or the archive, are never typed.

## Change your master password

Open **Settings → Account** and click **Change…**. Your vault items stay the same: only the key that protects them changes. The server logs out all your devices. VaultDesk logs in again by itself with the new password. If the server asks for two-step login, you see the login screen instead.

The hint you enter replaces your current hint. Vaultwarden does not tell VaultDesk your current hint, so the field starts empty there.

## Organization policies

VaultDesk applies these policies the way the official apps do:

| Policy | Effect in VaultDesk |
| --- | --- |
| Password generator | Sets the generator's type, minimum length and required characters |
| Remove individual vault | New items must go into an organization |
| Remove Send, Send options | Turns off creating and editing Sends, or hiding your email in them |
| Maximum vault timeout | Caps **Lock after inactivity** |
| Remove personal vault export | Turns off exporting **My vault** |
| Remove unlock with PIN | Turns off PIN unlock and removes a PIN you set |
| Restricted item types | Turns off creating cards |
| Master password requirements | Checks a new master password when you change it |

As in Bitwarden, owners and admins are exempt from some policies. Vaultwarden does not offer the maximum vault timeout or personal vault export policies.

## Where your data lives

| What | Where | Protection |
| --- | --- | --- |
| Settings, account info, offline vault copy | `%APPDATA%\VaultDesk` | Vault fields stay encrypted with your vault key |
| Sign-in token, Cloudflare token, "remember this device" token | Windows Credential Manager, under `VaultDesk` | Windows credential store |
| PIN and Windows Hello unlock keys | Windows Credential Manager, under `VaultDesk` | Encrypted with your PIN or a Windows Hello key. Deleted when you log out |
| Website icons | `%APPDATA%\VaultDesk\icons` | Not encrypted. Deleted when you log out |
| Accounts you add after the first | `%APPDATA%\VaultDesk\accounts\<id>`, and `VaultDesk.<id>` in Windows Credential Manager | The same protection as the first account. Deleted when you log out of that account |
| `bitwarden://` link handler | `HKEY_CURRENT_USER\Software\Classes\bitwarden` | Added only while VaultDesk waits for Duo, and only when no other app owns the link. Removed after |
| Decrypted vault | Memory, only while unlocked | Programs not running as administrator cannot read it. Keys and decrypted items are wiped when the vault locks |

The uninstaller asks whether to delete this data. To delete it yourself, run `vault-desk.exe --purge-data`.

## Not supported yet

- Approving login requests from other devices (VaultDesk can send them, not approve them)
- Items in Bitwarden's newer "blob" format (accounts on V2 encryption)
- Managing an organization (members, groups, collections, policies). Use the web vault for that.

## Build from source

You need Rust (stable) on Windows 10 or later. The first build takes about 5 minutes.

```powershell
git clone https://github.com/juddisjudd/vault-desk
cd vault-desk
cargo run -p vault-desk
```

| Command | What it does |
| --- | --- |
| `cargo run -p vault-desk -- --demo` | Opens a sample vault with no server (debug builds only) |
| `cargo test -p vault-desk-core` | Runs the core tests, including the official Bitwarden test vectors |
| `pwsh scripts/build-installer.ps1` | Builds the release app and the installer into `dist/`. Needs [Inno Setup 6](https://jrsoftware.org/isinfo.php): `winget install JRSoftware.InnoSetup` |
| `scripts/build-macos-app.sh` | On a Mac, builds the release app into `dist/VaultDesk.app`. The app is signed ad hoc, not notarized |

| Folder | Contents |
| --- | --- |
| `crates/core` | Server protocol, encryption, vault model, import/export, updater. No UI. |
| `crates/app` | The desktop app, built with [GPUI Kit](https://gpui-kit.com) |
| `installer/` | Inno Setup script |
| `scripts/` | Installer build, icon generation, update key setup |
| `.github/workflows/` | CI on every push, releases on every `v*` tag |

## Releasing

Pushing a `v*` tag builds the installer, signs it and publishes a GitHub Release. Installed copies check for releases every 6 hours. They install an update only if its signature matches, then restart.

One-time setup, about 10 minutes:

1. Run `pwsh scripts/new-update-key.ps1`. It saves a private signing key in your home folder and prints the public key.
2. Run the two `gh` commands it prints. They store the private key as the `UPDATE_SIGNING_KEY` secret and the public key as the `UPDATE_PUBLIC_KEY` variable.
3. Back up the key file offline. Anyone who has it can publish updates that VaultDesk will install.

Each release:

1. Set `version` under `[workspace.package]` in `Cargo.toml`.
2. Commit, then run `git tag v<version>` and `git push origin v<version>`.

The release job stops if the tag and `Cargo.toml` disagree, or if the two keys don't match. Builds made on your own computer have no key, so their updater stays off.

## License

GPL-3.0. See [LICENSE](LICENSE).

Passphrases use the [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, licensed [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/) (`crates/core/data/eff_large_wordlist.txt`).

The Vaultwarden name and logo (`assets/vaultwarden/`) belong to the Vaultwarden project. VaultDesk is an independent app. It is not affiliated with or endorsed by Vaultwarden or Bitwarden.
