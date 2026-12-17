# LutziGoz-LPK (Lutzi Persistence Killer) ToolSet-Free Bundle
Copyright (c) 2025 LutziGoz lutzigoz@lutzigoz.com
# LutziLyzer 2025
**COM & SID static persistence detection — one repo, two tools (free).**  
Windows-focused, offline-friendly, strict static checks first. Optional VT/AI only **when you choose**.

<img width="1024" height="1024" alt="ChatGPT Image Aug 9, 2025, 03_07_15 PM" src="https://github.com/user-attachments/assets/045d8919-b725-4767-8d03-ea1021ab2115" />


## Tools Included

- **LutziCOMLyzer - Advanced Persistence Detector** (`LutziCheckSuspiciousCOM.py`)  
  Deep forensic scanner for COM, WinRT, and indirect persistence vectors.  
  • Performs multi-layer validation: existence, signature, trusted path, ownership, dispatch test, hash matching.  
  • Detects orphaned/broken CLSIDs, Active Setup/Winsock persistence, and stealth COM-based persistence.  
  • Optional integration with VirusTotal and AI reasoning for high-confidence threat classification.  

- **LutziSIDHunter - Advanced Terminator THreats** (`tt7.ps1`)  
  Advanced registry/SID/ACL forensic utility.  
  • Scans live or offline hives for anomalous or malicious SIDs.  
  • Repairs ACLs, removes persistence keys, and backs up/restores registry hives.  
  • Supports writing cleaned hives back to the system and verifying post-install clean state.  
  • Includes optional download/burn of clean Windows ISOs for secure rebuilds.
---
## ✨ What it does
- **Static first:** file existence, Authenticode signature, trusted-path / allowlist checks.
- **Focused scope:** COM CLSIDs & common indirect persistence surfaces; SID/ACL anomalies.
- **Offline/Safe Mode friendly:** designed to run without “tickling” persistence.
- **Operator-controlled escalation:** *only if an entry remains suspicious* you can opt-in to:
  - **VirusTotal** lookup (requires your API key)
  - **AI reasoning** summary (requires your API key)
- **Runtime:** a full deep scan can take **~4 hours** on big systems — be patient.
- **Output:** CSV/JSON **only when you ask for export** (no endless auto-logging).

---
## 🔧 Requirements for PY+PS1.
> • **LutziCOMLyzer**  (Python)

  - **Windows 7/8/10/11 Administrator Privileges recommended

  - **Python 3.8.6+

  - **PowerShell available in PATH (for signature checks on Windows)

  - **(Optional) VirusTotal / AI keys if you choose those paths

> • TT7 (PowerShell)

  - **Windows 7/8/10/11, Administrator Privileges recommended

  - PowerShell 5.1+ (or 7+), Set-ExecutionPolicy Bypass -Scope Process -Force when running locally

  - VSS optional and recommended also if you want to snapshot locked hives for Offline Scan Mode trough RAM-OS
  - I Recommended to use by The Compatible Tool to Complete this Mission Perfectly, <a href="https://github.com/lutzigoz/LVC-LutziVentoyCasts" target="_blank">LVC-Lutzi Ventoy Casts</a> Tool and Create your own USB-WindowsOS ENVIRONMENT ONLY ON RAN - Crucial to discover the entire Persistences, Then scan via some Only USB-WindowsOS Environment to be able to working with Powershell and Windows FileSystem (such as 'Hiren's BCD ETC).
  - working on offline dump to take Full-Control on Environment that you working on (Enter "2" on Main Menu).
  

  

  
---
## 🗂 Outputs ("menu-driven / interactive mode")
- **LutziCOMLyzer**: `com_scan.csv` (CLSID, path, exists, signed, trusted, hash, notes).
- **Optional**: reasoning snippets when you used AI; VT verdict when you used VT.
-   TT7: services.csv/json, tasks.csv/json, com_hotspots.csv/json, ifeo.csv/json, appcontainer.csv/json, acl_report.csv/json (Automatically will export during Search Processing).
➡️ By design there is no continuous auto-logging. You decide when to export.

---
## ⚙️ Allow/deny lists

  -  The tool uses trusted paths and signer allowlists (built-in + yours).

  -  You can extend with your own whitelist / blacklist concepts (e.g., based on LOKI or your org’s intel) and mix it with Loki db.
  - this is actually for first, should update loki db and more relevant, then continue to scan and detection steps.
  -  Anything whitelisted is never sent to VT/AI.


## 🛡 Safety & ethics

  - For defensive use on systems you own or are authorized to analyze.

  - No destructive actions are included by default.

  - Do not send samples or “live malware” to me. This repo is not a dropbox or a lab service.

## ❓Support & feedback

- Found a bug? Have a feature request?
- Open an Issue on the repo with steps to reproduce and sanitized logs if possible.

- For collaboration ideas: use GitHub Issues/Discussions.
---
## 🧭 When to use it
- Suspect a **stubborn persistence** returning after cleanup.
- Need a **static, explainable** triage (no secret black magic).
- Preparing for **firmware-level checks** (Intel ME / SPI flash) if software-level is clean but persistence returns.
## 🚨 Post-NemesIIS Triage (December 2026)

Following active, in-the-wild exploitation of **CVE-2026-142748
(NemesIIS)** and **CVE-2026-105519** against IIS / ASP.NET servers,
LPK can be used for post-compromise persistence hunting on affected
Windows hosts:

- COM object hijacking on orphaned / suspicious CLSIDs
- Active Setup persistence entries
- Winsock LSP abuse
- Registry / SID / ACL anomalies left by web shell operators
- Startup folder & RUN key persistence used by follow-up infostealers

**Recommended workflow:** run from a clean boot environment
(e.g. USB-WindowsOS via LVC) or against an offline hive dump for
tamper-free results, before any rebuild decision.

If ASP.NET machine keys were stolen from a compromised server,
assume persistence survives patching — rotate keys, triage with LPK,
and rebuild if findings go beyond discovery.

> **Heads up (future docs):** if persistence keeps coming back, check Intel ME and consider SPI flash reprogramming with a clean BIOS image. A simple Video guide + SPI walk-through look at folloing Videos.
## "When Hardware Making Love With Software"
- connect to chip directly.

- (Video-1).

[![Watch the video](t.jpg)](https://github.com/user-attachments/assets/62a99e55-c11a-47af-b2db-6aa85aa3bc58)

- erase > program > verify (2 video parts).

- (Video-2-a).

[![Watch the video](t.jpg)](https://github.com/user-attachments/assets/a1a953d7-b018-4f13-913c-49edb0068d02)

- (Video-2-b).

[![Watch the video](t.jpg)](https://github.com/user-attachments/assets/7690376e-c7f8-43a7-9e95-e08942df8e90)


<img width="1024" height="1024" alt="FREEDOM" src="https://github.com/user-attachments/assets/7e02cab0-45b3-4cbd-b8e9-18f07590122b" />

---

## Quick Start

- All tools run in MAIN MENU mode: the user chooses actions step-by-step. 
- Reports (CSV/JSON/XML) and escalations (VirusTotal/AI) are generated **only when explicitly selected by the user**.

### 1) LutziCOMLyzer
## from an elevated cmd/powershell in the repo folder
- python "./LutziCheckSuspiciousCOM.py"
### Main Menu Overview
Both the Python and PowerShell tools use an interactive MAIN MENU.

Typical options include:

-  "Enter 'h' to get help"
-  "Enter 'u' to update known_good and known_bad checksums (Recommended before each scan)"
-  "Enter '1' to Scan COM Suspicious/Malicious"
-  "Enter '2' to Restore Reg file"
-  "Enter '3' to run COM-Based Indirect Persistence Scan"




 ## Notes

  - Static Mode = Recommended.

 - On a big machine, expect ~4 hours for a deep pass.

 - If something survives the static filters, the tool will ask you whether to run VT and/or AI.
 - Nothing is sent anywhere unless you choose it and provide keys.

➡️ Nothing runs automatically: every action, export, or escalation is chosen interactively in the MAIN MENU.

### 2) TT7
# from an elevated PowerShell in the repo folder
- Set-ExecutionPolicy Bypass -Scope Process -Force
- .\tt7.ps1
- ## Main Menu (PowerShell)

`LutziSIDHunter.ps1` runs entirely in interactive MAIN MENU mode.  
When you launch the script, you will see a menu similar to this:

[1] Scan & Clean LIVE registry (Administrator only)  
[2] Dump & Analyze (create hive dumps, optional offline scan)  
[3] Restore or Backup (offline analysis / forensic backup)  
[4] Write Cleaned Hives Back to System  
[5] Manual SID Removal Utility  
[6] Download Clean Windows 11 ISO & Burn to USB  
[7] Post-Install CleanBoot State Verification  
[H] Display Help  
[0] Exit  

➡️ **Nothing runs automatically.** Every action (scan, cleanup, backup, ISO download) is executed only when you choose it from the menu.


- Output CSV/JSON/XML automatically.
> ### Heads-up: Deep Scan Runtime
> `tt7` performs a **full persistence sweep** across services, drivers, COM, WMI, scheduled tasks, LSASS hooks, userland autoruns, and more.  
> On large systems or multi-disk environments this can take **many hours (up to ~24h)**, especially when:
> - scanning network-mounted volumes or very large profile stores,
> - collecting extended metadata / hashes from cold storage,
> - running with maximum verbosity and artifact preservation.
> **Tips to speed it up**
> - Best practice: run from a **clean offline environment** (Hiren’s BootCD, WinPE, or similar) to avoid persistence evasion.
> - If running live, prefer **local disks** over remote mounts.
> - Run as admin with **PowerShell 7+**.
> - Start with targeted scopes first (e.g., `-Scope Autoruns,COM,Tasks`) then expand.
> - Exclude known-good bulk paths with `-ExcludePath`.
>
> **OPS rule:** Let the long scan finish once started — partial runs can miss chained persistence.

---
## 📜 License

###LutziGoz MIT License (2025)

Copyright (c) 2025 LutziGoz lutzigoz@lutzigoz.com

https://lutzigoz.com

![lUTZIgOZGIF](https://github.com/user-attachments/assets/b6b40d47-02bb-4d4c-b8ce-ab9f3e08a6f0)

This project is licensed under the **MIT License**.

You are free to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of this software, 
in both open-source and proprietary projects, for personal or commercial purposes.

Attribution is not required but appreciated.  
Use of the author’s name or branding for endorsement requires permission.

> **Disclaimer:** This software is provided *"AS IS"*, without warranty of any kind, express or implied.  
> The author is not liable for any damages, misuse, or consequences arising from use.

📄 See the [LICENSE](LICENSE) file for full details.


---
If you find an issue, need a fix, or want to collaborate:
📧 lutzigoz@lutzigoz.com  
We can work on projects together, test new ideas.  
---
