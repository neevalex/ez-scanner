# EZ Scanner

![EZ Scanner screenshot](screenshot.jpg)

Recursive malicious code scanner for source/text files that you have downloaded from sketchy internet sites. 

This is a heuristic scanner, not a guarantee of compromise detection.
But should detect most of the common "sketchy code" shit patterns that are often found in malicious payloads, webshells, and obfuscated scripts. It's designed to be fast and easy to use for quick triage of downloaded code.

It helps with quick triage by scoring findings and labeling risk per file (`LOW` -> `CRITICAL`).

## What It Does

- Recursively scans a target directory
- Detects common suspicious patterns (obfuscated JS/PHP, PowerShell encoded commands, download-and-execute chains, possible exfiltration markers, etc.)
- Calculates a risk score and risk level per file
- Prints file path, risk score, risk level, and short evidence snippets
- Can save a plain-text report to a file

## Important Disclaimer

This is a heuristic scanner, not a full malware analysis engine. A clean result does **not** guarantee safety, and flagged files can include false positives.

## Requirements

- Python 3.10+
- No third-party dependencies

## Quick Start

Run from the repository:

```bash
python3 ezscanner.py /path/to/folder
```

Show help:

```bash
python3 ezscanner.py --help
```

## Install Globally

Because this project is a single Python script (not a packaged PyPI app), the easiest global install is to place the script on your `PATH`.

### macOS / Linux

1. Download and install to `/usr/local/bin`:

```bash
sudo curl -fsSL https://raw.githubusercontent.com/<YOUR_GITHUB_USERNAME>/ez-scanner/main/ezscanner.py -o /usr/local/bin/ezscanner
```

2. Make it executable:

```bash
sudo chmod +x /usr/local/bin/ezscanner
```

3. Run it from anywhere:

```bash
ezscanner /path/to/folder
```

### User-Only Install (No sudo)

```bash
mkdir -p "$HOME/.local/bin"
curl -fsSL https://raw.githubusercontent.com/<YOUR_GITHUB_USERNAME>/ez-scanner/main/ezscanner.py -o "$HOME/.local/bin/ezscanner"
chmod +x "$HOME/.local/bin/ezscanner"
```

Then ensure `$HOME/.local/bin` is in your `PATH`.

### Windows (PowerShell)

Save `ezscanner.py` somewhere in your user tools folder (for example `%USERPROFILE%\\bin`) and add that folder to `PATH`. Then run:

```powershell
python ezscanner.py C:\path\to\folder
```

## Usage

```bash
ezscanner [target] [--min-score N] [--output report.txt]
```

### Arguments

- `target`: Directory to scan (default: current directory)
- `--min-score`: Minimum score required to include a file in output (default: `1`)
- `--output`: Write report to a file (plain text, no ANSI colors)

## Examples

Scan current directory:

```bash
ezscanner .
```

Only show medium/high-ish findings (score >= 5):

```bash
ezscanner . --min-score 5
```

Save report to file:

```bash
ezscanner /tmp/suspicious-drop --output scan-report.txt
```

## Notes

- Very large files (>5 MB) are skipped
- Non-text/binary files are skipped
- Common heavy folders (like `.git`, `node_modules`, `dist`, `build`) are skipped for speed

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.
