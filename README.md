# Management Wants a Word — Forensics Writeup

**Event:** Hacker Holidays · The Byte Lotus Hotel
**Category:** Forensics
**Difficulty:** Hard
**Flag format:** `THM{...}`

> Housekeeping found a guest's laptop left behind after an early checkout, Room 214, registered to a "Vera." IT pulled a full triage before wiping it for the next guest.
>
> Hunt down the artifacts scattered across her machine and figure out how they fit together. Somewhere in that trail is a password she never meant to leave behind. Follow it, and it'll open a door to something she was keeping very quiet.

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Skills Demonstrated](#-skills-demonstrated)
- [Challenge Files](#-challenge-files)
- [Attack Path Summary](#-attack-path-summary)
- [Setup — Windows](#-setup--windows)
- [Setup — Kali Linux](#-setup--kali-linux)
- [Stage 1: Recovering the Browser-Saved Credential](#stage-1-recovering-the-browser-saved-credential)
- [Stage 2: Cracking Open the VeraCrypt Container](#stage-2-cracking-open-the-veracrypt-container)
- [Stage 3: Finding the Flag](#stage-3-finding-the-flag)
- [Troubleshooting](#-troubleshooting)
- [Key Takeaways](#-key-takeaways)
- [Disclaimer](#-disclaimer)

---

## 🔍 Overview

This challenge provides a **KAPE-style forensic triage export** of a Windows laptop belonging to a guest named "Vera." The goal is to reconstruct her activity from disk artifacts, recover a password she saved in her browser without realizing it, use that password to unlock a hidden VeraCrypt container, and extract a flag hidden inside a document within it.

This writeup documents the **full, reproducible process** on both **Windows** and **Kali Linux**, since the tooling differs slightly between platforms.

---

## 🛠 Skills Demonstrated

- Windows registry hive analysis (SAM / SECURITY / SYSTEM)
- DPAPI (Data Protection API) masterkey decryption
- Chrome/Chromium saved-credential decryption
- Browser artifact forensics (History, Login Data, Web Data / Autofill)
- VeraCrypt volume header parsing and PBKDF2/AES-XTS internals
- FAT32 filesystem mounting from a decrypted raw image
- PDF embedded-object extraction

---

## 📦 Challenge Files

The attached zip (`management-wants-a-word-forensics.zip`) contains a KAPE-collected triage export with the following structure (paths abbreviated):

```
KAPE/
└── C/
    ├── Windows/System32/config/        # SAM, SECURITY, SOFTWARE, SYSTEM hives
    └── Users/vera/
        ├── AppData/Local/Google/Chrome For Testing/User Data/Default/
        │   ├── History          # SQLite: browsing history
        │   ├── Login Data       # SQLite: saved passwords (DPAPI-encrypted)
        │   └── Web Data         # SQLite: autofill data
        ├── AppData/Roaming/Microsoft/Protect/<SID>/
        │   └── <masterkey-guid> # DPAPI masterkey file
        └── Documents/
            └── backup           # 100MB unlabeled file — VeraCrypt container
```

> ⚠️ Extract the zip (~220MB) before starting. It is NOT included pre-extracted due to size.

---

## 🗺 Attack Path Summary

| Stage | Goal | Key Artifact | Tool |
|---|---|---|---|
| 1 | Recover Windows account password | `SAM`/`SECURITY`/`SYSTEM` hives → LSA secret | `pypykatz` |
| 2 | Decrypt DPAPI masterkey | Protect folder masterkey file | `pypykatz dpapi` |
| 3 | Decrypt saved Chrome credential | `Login Data` + `Local State` | `pypykatz dpapi chrome` |
| 4 | Open the hidden container | `Documents/backup` (VeraCrypt) | `VeraCrypt 1.26.29` |
| 5 | Extract the flag | PDF invoice inside the container | `pdfimages` / manual viewing |

**Why version 1.26.29 matters:** a social-media post found in the challenge ("why did Patch tell me this version number 1.26.29") is a direct pointer — `1.26.29` is the actual current stable release of **VeraCrypt**. Using this specific version avoids any header-format/KDF compatibility surprises when opening the container.

---

# 🪟 Setup — Windows

## 1. Install prerequisites

Install **Python 3.10+** from [python.org](https://www.python.org/downloads/) (check "Add to PATH" during install), then open **PowerShell** and run:

```powershell
pip install pypykatz
```

Install **DB Browser for SQLite** (for manually inspecting `History` / `Login Data` / `Web Data`):
👉 https://sqlitebrowser.org/dl/

Install **VeraCrypt 1.26.29**:
👉 https://www.veracrypt.fr/en/Downloads.html — download `VeraCrypt Setup 1.26.29.exe`, run the installer, accept defaults.

## 2. Extract the challenge archive

```powershell
Expand-Archive -Path management-wants-a-word-forensics-hh-day-14.zip -DestinationPath C:\case
cd C:\case\*\KAPE
```

## 3. Dump Windows secrets from the registry hives

```powershell
pypykatz registry --sam "C\Windows\System32\config\SAM" `
  --security "C\Windows\System32\config\SECURITY" `
  --software "C\Windows\System32\config\SOFTWARE" `
  "C\Windows\System32\config\SYSTEM"
```

Look for:
- `LSA Default Password` → the plaintext account password
- The `vera` user's **SID** and **NT hash** under the SAM secrets section

## 4. Generate DPAPI prekey candidates

```powershell
$SID = "S-1-5-21-XXXXXXXXXX-XXXXXXXXXX-XXXXXXXXXX-1000"   # from step 3
pypykatz dpapi prekey password $SID "RECOVERED_PASSWORD" -o prekeys.txt
```

## 5. Decrypt the DPAPI masterkey

```powershell
$MK = "C\Users\vera\AppData\Roaming\Microsoft\Protect\$SID\<guid-file>"
pypykatz dpapi masterkey $MK prekeys.txt -o masterkeys.txt
```

## 6. Decrypt the saved Chrome credential

```powershell
$LS = "C\Users\vera\AppData\Local\Google\Chrome For Testing\User Data\Local State"
$LD = "C\Users\vera\AppData\Local\Google\Chrome For Testing\User Data\Default\Login Data"
pypykatz dpapi chrome masterkeys.txt $LS --logindata $LD
```

This prints the decrypted `user:` / `pass:` pair directly.

> 💡 Optional manual cross-check: open `Login Data`, `Web Data`, and `History` in DB Browser for SQLite to see the raw tables (`logins`, `autofill`, `urls`) referenced above.

## 7. Mount the VeraCrypt container

Open **VeraCrypt GUI** → **Select File** → browse to
`C:\case\...\KAPE\C\Users\vera\Documents\backup` → **Mount** → enter the password recovered in step 6.

Or via command line:

```powershell
veracrypt /v "C:\case\...\KAPE\C\Users\vera\Documents\backup" /l Z /p "RECOVERED_PASSWORD" /q
```

## 8. Find the flag

```powershell
explorer Z:\
```

Navigate to `secret_financial_documents\important_invoice_byte_lotus.pdf` and open it. The flag is printed as a line item in the invoice table.

```powershell
veracrypt /d Z /q   # unmount when done
```

---

# 🐧 Setup — Kali Linux

## 1. Install prerequisites

```bash
sudo apt update
sudo apt install -y python3-pip sqlitebrowser mtools cryptsetup-bin exfat-fuse
pip install pypykatz --break-system-packages
```

### Install VeraCrypt 1.26.29 (not in Kali's default repos)

**Recommended — AppImage (simplest, no dependency issues):**

```bash
cd ~/Downloads
wget https://launchpad.net/veracrypt/trunk/1.26.29/+download/VeraCrypt-1.26.29-x86_64.AppImage
chmod +x VeraCrypt-1.26.29-x86_64.AppImage
sudo mv VeraCrypt-1.26.29-x86_64.AppImage /usr/local/bin/veracrypt
veracrypt --version
```

**Alternative — .deb package:**

```bash
cd ~/Downloads
wget https://launchpad.net/veracrypt/trunk/1.26.29/+download/veracrypt-console-1.26.29-Debian-13-amd64.deb
sudo apt install -y ./veracrypt-console-1.26.29-Debian-13-amd64.deb
# If dependency errors appear:
sudo apt --fix-broken install
```

## 2. Extract the challenge archive

```bash
unzip management-wants-a-word-forensics-hh-day-14.zip -d ~/case
cd ~/case/*/KAPE
```

## 3. Dump Windows secrets from the registry hives

```bash
pypykatz registry --sam C/Windows/System32/config/SAM \
  --security C/Windows/System32/config/SECURITY \
  --software C/Windows/System32/config/SOFTWARE \
  C/Windows/System32/config/SYSTEM
```

Note the `LSA Default Password` and the `vera` user's **SID**/**NT hash**.

## 4. Generate DPAPI prekey candidates

```bash
SID="S-1-5-21-XXXXXXXXXX-XXXXXXXXXX-XXXXXXXXXX-1000"
pypykatz dpapi prekey password "$SID" "RECOVERED_PASSWORD" -o prekeys.txt
```

## 5. Decrypt the DPAPI masterkey

```bash
MK="C/Users/vera/AppData/Roaming/Microsoft/Protect/$SID/<guid-file>"
pypykatz dpapi masterkey "$MK" prekeys.txt -o masterkeys.txt
```

## 6. Decrypt the saved Chrome credential

```bash
LS="C/Users/vera/AppData/Local/Google/Chrome For Testing/User Data/Local State"
LD="C/Users/vera/AppData/Local/Google/Chrome For Testing/User Data/Default/Login Data"
pypykatz dpapi chrome masterkeys.txt "$LS" --logindata "$LD"
```

This prints the decrypted `user:` / `pass:` pair directly.

> 💡 Optional manual cross-check: `sqlitebrowser "Login Data"` / `"Web Data"` / `History` to inspect the `logins`, `autofill`, and `urls` tables yourself.

## 7. Mount the VeraCrypt container

```bash
mkdir -p ~/case/mnt
veracrypt --text --non-interactive \
  --password="RECOVERED_PASSWORD" \
  --pim=0 --keyfiles="" \
  "C/Users/vera/Documents/backup" ~/case/mnt
```

If mounting via FUSE has issues, list the mapped device and mount read-only instead:

```bash
veracrypt --text --list
sudo mount -o ro /dev/mapper/veracrypt1 ~/case/mnt
```

## 8. Find the flag

```bash
find ~/case/mnt -type f
```

You'll find `secret_financial_documents/important_invoice_byte_lotus.pdf`. Since the flag is embedded in a scanned/rasterized invoice image inside the PDF (not as extractable text), pull the image out and view it:

```bash
pdfimages -all ~/case/mnt/secret_financial_documents/important_invoice_byte_lotus.pdf ~/case/invoice
xdg-open ~/case/invoice-000.png
```

Read the flag off the invoice line item.

```bash
veracrypt -d ~/case/mnt   # unmount when done
```

---

## 🩹 Troubleshooting

| Problem | Fix |
|---|---|
| `pip install` fails with "externally-managed-environment" (Kali/modern Debian) | Add `--break-system-packages`, or use a venv: `python3 -m venv venv && source venv/bin/activate` |
| `apt install veracrypt` → "Unable to locate package" | VeraCrypt has never shipped in Debian/Kali/Ubuntu default repos — use the AppImage or official `.deb` instead (see above) |
| VeraCrypt `.deb` fails on dependencies | `sudo apt --fix-broken install`, or fall back to the AppImage |
| `pypykatz dpapi chrome` returns nothing / wrong password | Double check the SID matches the masterkey folder name exactly, and that you used the LSA password (not a guessed one) in step 4 |
| VeraCrypt says "incorrect password" | Re-verify the decrypted credential from step 6 — extra whitespace or truncation during copy/paste is the most common cause |
| Mounted volume shows as empty / wrong filesystem | Confirm you mounted the **file container** (`backup`), not a partition inside it — no extra `/dev/sdX` partition selection is needed for a file-container volume |

---

## 🎯 Key Takeaways

- Browsers store more than "remembered passwords" — **autofill data** (`Web Data` → `autofill` table) can leak values a user typed but never explicitly asked the browser to save.
- DPAPI-encrypted secrets (like Chrome's saved passwords) are **only as strong as the Windows account password protecting them** — if that password is recoverable from the registry (e.g. an LSA autologon secret), the whole chain unravels.
- VeraCrypt/TrueCrypt containers have **no visible file signature** — that's by design (plausible deniability) — but the file is still just AES-XTS-encrypted raw bytes once you have the correct key.
- Version numbers dropped casually in social posts/logs are sometimes literal hints, not flavor text.
- Flags aren't always in plaintext — check **rasterized/embedded content** (like an image inside a PDF) as well as text.

---

## 📎 Attachments

- `management-wants-a-word-forensics.zip` — original challenge files (KAPE triage export)

---

## ⚠️ Disclaimer

This writeup documents the solution to a **legally provided, intentionally-designed CTF challenge** (Hacker Holidays event). All techniques shown (DPAPI decryption, VeraCrypt header analysis, credential recovery) are demonstrated **only against the provided training artifacts** and are standard, publicly documented DFIR/forensics methodology. Do not apply these techniques against systems or data you do not have explicit authorization to test.

---

*Writeup by Krishnaraj B — feel free to reach out for questions about the methodology.*
