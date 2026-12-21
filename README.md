# The Scripting Syndicate: Live Threat Intel

A Python tool that scans a host or subnet with nmap, matches the services it finds to known CVEs, and writes a CSV and a PDF report. Each CVE is scored from NIST NVD, described from CIRCL, and checked against the CISA Known Exploited Vulnerabilities (KEV) catalog.

Only scan systems you own or have written permission to test. The tool asks you to confirm that before it does anything.

## Setup

Install [nmap](https://nmap.org/download) first, then:

```
pip install -r requirements.txt
```

An NVD API key is optional and raises the NIST rate limit. [Request one](https://nvd.nist.gov/developers/request-an-api-key) and set it as an environment variable. Don't put it in `settings.ini`.

```
$env:NVD_API_KEY = "your-key"      # PowerShell
export NVD_API_KEY="your-key"      # Linux and macOS
```

## Usage

```
python threat_intel.py                  # menu: localhost, local network, or a custom target
python threat_intel.py 192.168.1.10     # go straight to one target
```

## Output

| File | Contents |
| --- | --- |
| `scan_report_<date>.csv` | Every open port and CVE, with score, severity, KEV status and remediation |
| `Executive_Report_<date>.pdf` | The same findings with a summary page |
| `operator.log` | Audit log of the run |

## Limits

CVE matches come from the service versions nmap detects, so a backported patch can show up as a false positive. Confirm a finding before acting on it.

## Team

Devon Brown (project lead and developer), Shannika Dyer (documentarian), Adam Timmons (tester), Edy Silveira de Souza (presenter). See the [changelog](CHANGELOG.md) for version history.
