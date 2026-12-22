# WinSec Analyzer Manual

For Windows 11 client. Start 64-bit PowerShell as administrator.
Import `WinSecAnalyzer.psm1` or run `./run.ps1` from PowerShell.

## Getting started

1. Select the local device and take a snapshot.

       winsec -s system

2. Review the saved evidence for NIST CSF 2.0.

       winsec -a system -n

3. Generate an HTML report and open its link.

       winsec -Report -ReportFormat Html

Menu keys

    F1                        → Opens help for the current screen.
    Tab                       → Completes the command.
    Shift+Tab                 → Moves back through suggestions.
    Esc                       → Returns to the previous screen.
    Q                         → Exits.

## Capture evidence

    winsec -s                                 # Capture every section.
    winsec -s identity                        # Capture Identity & Access only.
    winsec -s windowsDefender                 # Capture Windows Defender only.
    winsec -s system -Collector tpm           # Capture the TPM control.

Write `system` without a hyphen. `winsec -s system` is equivalent to `winsec -Scan -Domain system`.

Capture options

    -s                        → -Scan
    -Domain <section>         → Selects a section by name.
    -Collector <control>      → Limits the snapshot to a single control, such as tpm or windowsFirewall.
    -Deep                     → Requests extra reads when available, for example in Windows Firewall.

Available sections

    system                    → System Security.
    network                   → Network Security.
    identity                  → Identity & Access.
    servicesHardening         → Services & Hardening.
    login                     → Logging & Auditing.
    logging                   → Alias for login.
    patch                     → Patch Management.
    all                       → Every section.

Open help for a section to see its controls.

## Analyze and correlate

    winsec -a network -n                      # Review network evidence for NIST.
    winsec -a uac -w                          # Evaluate WinSec Baseline rules for UAC.
    winsec -r 1                               # Correlate network and service data.

Analysis and correlation options

    -a <section or control>   → -Analyze. Chooses which saved evidence to analyze.
    -n                        → -Nist. Saves Markdown with findings and NIST CSF 2.0 references.
    -w                        → -WinSecBaseline. Saves Markdown with deviations, risks, and technical references.
    -r                        → -Correlate. Relates data from a single snapshot.

Use one framework per analysis. With `-r` or `-Correlation`, the number selects a pair.

    1   Network Security + Services & Hardening
    2   Identity & Access + Logging & Auditing
    3   Network Security + Identity & Access
    4   System Security + Logging & Auditing

`winsec -r` and `winsec -Correlation 5` run all four correlations.

## Find snapshots and open reports

    winsec -List                              # List saved manifests.
    winsec -Report                            # Save a JSON report.
    winsec -Report -ReportFormat Html         # Save an HTML report.
    winsec -Report -ReportFormat All          # Save all three formats.

Report options

    -List                     → Shows the saved manifests or a message if there are no snapshots.
    -Report                   → Saves a report inside the selected snapshot.
    -ReportFormat Json        → Generates JSON. This is the default.
    -ReportFormat Html        → Generates HTML to read in a browser.
    -ReportFormat Csv         → Generates CSV to open in a spreadsheet.
    -ReportFormat All         → Generates the report in all three formats.

In Windows Terminal, open the report URL with Ctrl + click.

## Choose a snapshot and data folder

    winsec -Report -Snapshot "C:/WinSec/snapshot/manifest.json"
    winsec -List -OutputRoot "C:/WinSec"

Storage options

    -Snapshot <path>          → Selects a snapshot folder or its manifest.json.
    -OutputRoot <path>        → Sets where WinSec saves and looks for snapshots.

Use `-Snapshot` to analyze, correlate, or generate a report.

If you open the menu with `-Snapshot`, select the device for that snapshot.
To change `-OutputRoot` from the menu, start a new session. Relative paths
start from the current PowerShell directory.

## Help and PowerShell options

    winsec                                    # Open the device inventory.
    winsec man                                # Open the Spanish manual.
    winsec man -Language en                   # Open the English manual.
    winsec -Help                              # Show the quick reference.
    winsec network -Help                      # Show help for Network Security.
    winsec -Help -Collector passwordPolicy    # Show help for a control.

Execution options

    -Language es              → Opens the Spanish manual. This is the default.
    -Language en              → Opens the English manual.
    -h                        → -Help. Shows the reference from PowerShell. Use F1 in the menu.
    -NoBanner                 → Hides the banner while running a command.
    -NonInteractive           → Runs an operation from an elevated PowerShell session without showing UAC.

## PowerShell shortcut commands

    win-defender              → Windows Defender.
    win-firewall              → Windows Firewall.
    win-bitlocker             → BitLocker.
    win-update                → Windows Update.
    win-network               → Network Security.
    win-identity              → Identity & Access.
    win-logging               → Logging & Auditing.
    win-services              → Services & Hardening.

    win-defender -s                           # Capture Windows Defender.
    win-defender -a -n                        # Review its evidence for NIST.

Each shortcut has a fixed target and accepts these options.

    -Scan (-s)                → Captures the shortcut's target.
    -Analyze (-a)             → Analyzes saved evidence for that target.
    -Nist (-n)                → Exports Markdown with NIST CSF 2.0 references.
    -WinSecBaseline (-w)      → Exports Markdown with risk and technical references.
    -Deep                     → Requests extra reads when available.
    -Snapshot                 → Selects a saved snapshot.
    -OutputRoot               → Sets the data folder.
    -Help (-h)                → Shows help for the target.
    -NonInteractive           → Runs from an elevated PowerShell session without showing UAC.
