![WinSec-Analyzer, Windows Security Auditor by mrRoot](assets/winsec-banner.png)

# WinSec-Analyzer

WinSec-Analyzer audits security settings on **Windows 11 client**. It captures evidence from the local machine and generates analyses and reports with **read-only access to Windows settings**.

[![Latest release](https://img.shields.io/github/v/release/MrFixRoot/WinSec-Analyzer)](https://github.com/MrFixRoot/WinSec-Analyzer/releases/latest)
![Windows 11 client](https://img.shields.io/badge/Windows-11%20client-0078D4)
![PowerShell x64](https://img.shields.io/badge/PowerShell-5.1%20%7C%207.6%20%2F%207.7-2563EB)
[![Windows CI](https://github.com/MrFixRoot/WinSec-Analyzer/actions/workflows/structure.yml/badge.svg?branch=main)](https://github.com/MrFixRoot/WinSec-Analyzer/actions/workflows/structure.yml)
[![Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-334155)](LICENSE)

[Download the latest release](https://github.com/MrFixRoot/WinSec-Analyzer/releases/latest) · [English manual](help/manual.en.md) · [Spanish manual](help/manual.es.md)

## Requirements

- Windows 11 client x64 and a PowerShell session running as administrator.
- Windows PowerShell 5.1 x64 or PowerShell 7 x64. PowerShell 7.6.11 and 7.7.1 were verified on Windows 11 Pro.
- An approved execution policy that permits local scripts. Evidence collection and analysis work offline.
- Control availability depends on the Windows edition, installed components, and provider permissions.

## Quick start

Download **Source code (zip)** from the release page, extract it, and open PowerShell as administrator in the project directory.

```powershell
.\run.ps1
```

The menu requests a window size of **120 columns × 35 rows**. Press **F1** for help, **Tab** to complete a command, **Esc** to go back, and **Q** to exit.

![WinSec-Analyzer menu showing a demo device and six sections](assets/winsec-preview.png)

*The menu with a demo device.*

To run commands directly, import the module from the same directory.

```powershell
Import-Module .\WinSecAnalyzer.psm1 -Force

winsec -s system
winsec -a system -n
winsec -a uac -w
winsec -Report -ReportFormat Html
```

This sequence captures **System Security**, generates its NIST analysis, and evaluates UAC with WinSec Baseline. The last command displays a link to the HTML report. In Windows Terminal, **Ctrl + click** opens the link.

## Commands

| Command | Result |
| --- | --- |
| `winsec -s` | Starts a capture across all 32 controls. |
| `winsec -s network -Collector smb` | Captures one control within a section. |
| `winsec -s windowsFirewall -Deep` | Includes interface types exposed by the Windows Firewall active policy store. |
| `winsec -a <control-or-section> -n` | Exports technical findings and their NIST CSF 2.0 references to Markdown. |
| `winsec -a <control-or-section> -w` | Exports deviations, risk levels, and WinSec Baseline references to Markdown. |
| `winsec -r 1` | Correlates evidence within the same snapshot. Use a number from 1 through 4 or omit it to run all four correlations. |
| `winsec -Report -ReportFormat All` | Saves an index of evidence and analysis in JSON, HTML, and CSV. |
| `winsec -List` | Lists saved manifests. |
| `winsec man` | Opens the Spanish manual. Use `winsec man -Language en` for English. |

Use `-Snapshot` with the folder or manifest of a specific capture. Use `-OutputRoot` to choose where captures are stored and found. For automation, start PowerShell as administrator and add `-NonInteractive`.

## Coverage

| Section | Selector | Evidence collected |
| --- | --- | --- |
| System Security | `system` | Defender, Firewall, BitLocker, Secure Boot, TPM, UAC, Credential Guard, and SmartScreen. |
| Network Security | `network` | SMB, RDP, WinRM, TCP and UDP endpoints, adapters, DNS, and proxy settings. |
| Identity & Access | `identity` | Users, groups, administrators, the guest account, password policy, and local user rights. |
| Services & Hardening | `services` | Services, Windows features, startup entries, local hardening, PowerShell, and software. |
| Logging & Auditing | `logging` | Audit policy, PowerShell logging, and event log channels. |
| Patch Management | `patch` | Windows Update, visible hotfixes, and pending reboot indicators. |

- **NIST CSF 2.0** maps evidence and technical deviations to framework outcomes. Achievement of those outcomes is assessed at the organizational level. [NIST CSWP 29](https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final)
- **WinSec Baseline 0.2.0** includes 17 automated checks for Windows 11 Pro client. The other controls describe the available evidence and what to review. Confirmed deviations receive a severity rating. [Rule pack](config/baselines/WinSec/windows11-pro.json)

## Output and privacy

WinSec saves captures in `device/` by default. Each capture contains a `manifest.json` with evidence status and SHA-256 hashes, plus one JSON file per saved control.

| Output | Location within the capture |
| --- | --- |
| NIST analysis | `export/nistcsf/<control-or-section>.md` |
| WinSec analysis | `export/winsecbaseline/<control-or-section>.md` |
| Correlations | `correlations/` |
| Reports | `report-*.report.json`, `report-*.report.html`, `report-*.report.csv` |

Each analysis also saves a JSON file for integrations. Analyze, Correlate, and Report read the selected snapshot. The result identifies evidence that is incomplete or could not be verified. Historical captures in canonical formats require the exact technical package associated with the capture for evidence verification.

Captures may contain hostnames, local settings, and inventory data. Keep `device/` and any custom output folder private. Remove identifiers and internal data before sharing a finding.

When running from a Git checkout, use `-OutputRoot` outside the checkout or list your data directories in `.git/info/exclude` before staging files.

## License and liability

**Copyright 2026 Norman López P. (mrRoot / MrFixRoot).** WinSec-Analyzer is distributed under the **Apache License 2.0**. When redistributing the project, include the license, mark modified files, and retain applicable attribution notices under Section 4. [LICENSE](LICENSE) · [NOTICE](NOTICE)

The software is provided **as is, without warranties**, subject to the terms of Sections 7 and 8 of the license. Use WinSec on systems you are authorized to audit and verify the findings before acting on them. Results describe the local evidence available to the tool and its technical scope.

[Official repository](https://github.com/MrFixRoot/WinSec-Analyzer) · [mrRoot on LinkedIn](https://www.linkedin.com/in/normanlp/)
