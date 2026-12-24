<h1 align="center"><img src="docs/screenshots/banner.png" width="700" alt="LogSentry"></h1>

<p align="center">
  <strong>SSH authentication log triage, with context before conclusions.</strong><br>
  Failed attempts, targeted users and traceable evidence — with optional VirusTotal enrichment.
</p>

<p align="center">
  <a href="https://github.com/lagunamanuel/logsentry/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lagunamanuel/logsentry/ci.yml?style=flat-square&amp;label=CI&amp;labelColor=24292f" alt="CI"></a>
  <a href="https://pypi.org/project/logsentry/"><img src="https://img.shields.io/pypi/v/logsentry?style=flat-square&amp;label=PyPI&amp;labelColor=24292f&amp;color=0e7490" alt="Latest LogSentry version on PyPI"></a>
  <a href="#installation"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fpypi.org%2Fpypi%2Flogsentry%2Fjson&amp;query=%24.info.requires_python&amp;style=flat-square&amp;label=Python&amp;labelColor=24292f&amp;color=0e7490" alt="Python version required by the latest PyPI release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-0e7490?style=flat-square&amp;labelColor=24292f" alt="GPLv3 license"></a>
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#display-modes">Display modes</a> ·
  <a href="#inspect-the-counted-attempts">Evidence</a> ·
  <a href="#results-and-export">Results</a> ·
  <a href="#performance-and-benchmarks">Benchmarks</a> ·
  <a href="#scope-and-limitations">Limitations</a>
</p>

<p align="center">
  <a href="docs/screenshots/overview.png"><img src="docs/screenshots/overview.png" width="700" alt="Local scan of examples/auth.log showing seven failures from 192.0.2.42 and five from 2001:db8::7"></a>
</p>

LogSentry is a lightweight command-line tool for system administrators, incident responders and forensic analysts investigating failed SSH logins.

**One SSH attempt can produce two log lines.** A search with `grep` may find both `Invalid user` and `Failed password` for the same attempt. LogSentry counts matching pairs once and can show both original lines so you can verify the count.

LogSentry fills the gap between one-off shell pipelines and full log analysis platforms. With a single command, you can group failures by IPv4 or IPv6 address, see which accounts were targeted and find the busiest time window for each IP. You can run it directly on a collected file without writing a custom script or indexing the log.

Analysis runs locally by default. You can optionally check selected public IPs with VirusTotal.

## Use cases

| Use case | How LogSentry helps |
| --- | --- |
| **System administration** | Review failed SSH logins on a Linux server and find IPs that reach a threshold within a time window. |
| **Incident response** | Investigate which accounts a suspicious IP targeted and when its activity peaked. |
| **Digital forensics** | Examine a collected log offline and verify counted attempts against the original text and line numbers. |
| **Security automation** | Export structured JSON for scripts and CSV for manual review in a single scan. |

## Installation

### PyPI (recommended)

Install LogSentry from [PyPI](https://pypi.org/project/logsentry/) with
[pipx](https://pipx.pypa.io/) and **Python 3.9+**:

```bash
pipx install logsentry
logsentry --help
```

To update an installation from PyPI:

```bash
pipx upgrade logsentry
```

### Debian package

Starting with **1.6.2**, download the `.deb` from
[GitHub Releases](https://github.com/lagunamanuel/logsentry/releases).
From the download directory, use the actual filename:

```bash
sudo apt install ./logsentry_1.6.3-1_all.deb
```

APT installs the dependencies. This is a standalone package distributed
by the project. To upgrade, install the newer `.deb` the same way.
To uninstall, run `sudo apt remove logsentry`.

Choose one installation method so an older executable on your `PATH`
does not take precedence. `command -v logsentry` shows which one will run.

<details>
<summary>Install a wheel from GitHub Releases</summary>

Download the `.whl` file from
[the latest release](https://github.com/lagunamanuel/logsentry/releases/latest)
and run the following from the download directory:

```bash
# Replace VERSION with the version in the downloaded filename.
pipx install ./logsentry-VERSION-py3-none-any.whl
logsentry --help
```

To replace a previous wheel installation, download the new wheel and run
`pipx install --force ./logsentry-VERSION-py3-none-any.whl` with its actual filename.

</details>

<details>
<summary>Install from source instead</summary>

These shell examples use a Linux/macOS-style environment.

```bash
git clone https://github.com/lagunamanuel/logsentry.git
cd logsentry
pipx install .
logsentry --help
```

For an editable development environment and tests, see [Development](#development).

</details>

## Quick start

**Try it offline.** LogSentry 1.6.2 and later include a [synthetic SSH log](examples/auth.log).
You can explore it without an SSH server, system log permissions or an API key:

```bash
logsentry --demo
logsentry --demo -w 60 -e
```

The first command shows the **two IPs** in the overview screenshot.
Only `192.0.2.42` qualifies in the second scan: its seven failures span
exactly 60 seconds. The five IPv6 failures span nearly three minutes.
[Follow the walkthrough](examples/README.md) to trace a correlated attempt and export the evidence.

Use `logsentry --help` for a summary or `man logsentry` for the full manual
on systems with a manual viewer. Minimal images may omit manual pages.
For your own file, replace `--demo` with `-l PATH`.

**Upgrading from 1.4.0 or earlier?** Since 1.4.1, analysis is local by
default. Omit `--no-vt` and replace `--premium` with `--vt-premium`.

**Local analysis — no API key or external requests:**

```bash
logsentry -l auth.log
```

**Inspect the source lines behind selected results:**

```bash
logsentry -l auth.log --ip 8.8.8.8 -e
```

**Save the same findings for a spreadsheet and a script:**

```bash
logsentry -l auth.log -e -o results.csv -o report.json
```

**Offline forensic analysis:**

```bash
logsentry -l evidence/auth.log --evidence-all -o findings.json -o findings.csv
```

Run this from a working directory containing an `evidence/` folder. Both reports
include source text and line numbers for every counted attempt from IPs that
meet the threshold. The reports are written outside the evidence folder.

**Optional VirusTotal enrichment:**

```bash
export VT_API_KEY="your_api_key_here"
logsentry -l auth.log --vt
```

The default threshold is **5 counted failed attempts per IP across the whole file**. No external requests are made unless `--vt` or `--vt-premium` is supplied, even when `VT_API_KEY` is configured. With enrichment enabled, only selected, globally routable unicast IPs are queried; usernames, timestamps and log contents are never sent to VirusTotal.

## Display modes

| Mode | Command | What appears |
| --- | --- | --- |
| **Local only** — default | `logsentry -l auth.log` | Context boxes only; no external requests |
| **Sequential enrichment** | `logsentry -l auth.log --vt` | One context box with its VT lookup, then the next IP |
| **Local-first enrichment** | `logsentry -l auth.log --vt --local-first` | All local context first, then compact IP + VT boxes |
| **Premium enrichment** | `logsentry -l auth.log --vt-premium` | VT lookups without delays; combine with `--local-first` if desired |

### Local first: inspect context before enrichment

<table>
  <tr>
    <th>1 · Local context</th>
    <th>2 · VirusTotal lookups</th>
  </tr>
  <tr>
    <td valign="top" width="50%"><a href="docs/screenshots/local-first-context.png"><img src="docs/screenshots/local-first-context.png" alt="First phase: all selected IPs and their local authentication context, without VirusTotal rows"></a></td>
    <td valign="top" width="50%"><a href="docs/screenshots/local-first-lookups.png"><img src="docs/screenshots/local-first-lookups.png" alt="Second phase: compact VirusTotal boxes for the same IPs, followed by the execution summary"></a></td>
  </tr>
</table>

Click either panel to enlarge. These are consecutive excerpts from the [same execution](docs/screenshots/local-first.png), not separate analyses.

`--local-first` changes presentation, not detection, lookup order or rate limits. Without an explicit VT mode it has no effect and does not enable external requests.

<details>
<summary>View sequential analysis and lookup results</summary>

![Sequential execution with context and VirusTotal inside each IP box](docs/screenshots/scan.png)

</details>

### Select a threshold or activity window

```bash
# At least 10 counted failures per IP across the whole file.
logsentry -l auth.log -t 10

# At least 5 counted failures per IP within an inclusive 60-second window.
logsentry -l auth.log -t 5 -w 60
```

### Filter specific IPs

```bash
# Analyze one IPv6 address.
logsentry -l auth.log --ip 2001:db8::1

# Analyze one IPv4 address.
logsentry -l auth.log --ip 8.8.8.8

# Select multiple addresses while keeping threshold and window conditions.
logsentry -l auth.log --ip 8.8.8.8 --ip 2001:db8::1 -t 5 -w 60
```

Without `--ip`, LogSentry considers both address families. Repeat `--ip`
to select a subset. Results retain file order and must still meet the
threshold and window conditions.

| Addresses in a log or filter | Counted together as |
| --- | --- |
| `2001:0DB8:0:0:0:0:0:1` and `2001:db8::1` | `2001:db8::1` |
| `::ffff:192.168.1.10` and `192.168.1.10` | `192.168.1.10` |

Equivalent addresses share a count and at most one lookup per scan.
Evidence preserves the original spelling on each source line.
Use individual IPs without hostnames, CIDR prefixes, zone IDs (`%eth0`)
or bracketed ports. IPv4 octets must have no leading zeros.

### Inspect the counted attempts

```bash
# Show up to 5 counted attempts per qualifying IP.
logsentry -l auth.log -e

# Inspect a sample from the selected activity window for one IP.
logsentry -l auth.log --ip 8.8.8.8 -t 5 -w 60 -e

# Show every counted attempt in that scope.
logsentry -l auth.log --ip 8.8.8.8 -t 5 -w 60 --evidence-all
```

<p align="center">
  <a href="docs/screenshots/evidence.png"><img src="docs/screenshots/evidence.png" width="448" alt="Local evidence for one IP: 286 global attempts, 32 in the selected window, and five sampled attempts with original log lines; evidence heading and attempt labels highlighted in cyan"></a>
</p>

The example shows five of the 32 attempts in the selected window,
alongside the whole-file total of 286. Click the image to enlarge.

`-e` / `--evidence` adds **local evidence inside each IP's context box**:
the log path, scope, number of attempts shown, and original source text
with **one-based physical line numbers**. In color-enabled terminals, the
section heading and attempt labels are cyan; log text remains unhighlighted.
Text is escaped for safe terminal display and wrapped rather than truncated.

- **Whole-file analysis:** the first five counted attempts in file order.
- **Window analysis:** the first five counted attempts in the selected,
  most active inclusive window, also in file order. “Showing X of Y”
  refers to that window; global counts remain visible above it.
- **Correlated entries:** an `Invalid user` / `Failed password` pair is
  one counted attempt with both source lines. The earlier supporting line
  may precede the selected window.
- **All attempts:** `--evidence-all` enables evidence on its own and
  takes precedence if combined with `-e` / `--evidence`.

Evidence respects `--ip`, threshold and window conditions; it does not
make additional IPs qualify or enable network requests. It works with
either VT mode. With `--local-first`, evidence appears only in the first
phase, not again in compact lookup boxes.

**Memory and output:** without either evidence option, original source
text is not collected for display. Enabling evidence retains source text
during analysis; the five-attempt sample limits what is shown, **not peak
memory usage**. `--evidence-all` can also produce very large output.

Evidence explains the count, **not whether an intrusion occurred**.
Add `-o results.csv`, `-o report.json` or both to save the IP context and
the same selected attempts as the terminal: the sample
with `-e`, or all attempts in scope with `--evidence-all`.

<details>
<summary>All command-line options</summary>

| Option | Meaning |
| --- | --- |
| `-l`, `--log LOG` | Read a UTF-8 SSH authentication log. Choose this or `--demo` |
| `--demo` | Analyze the bundled sample offline. Incompatible with `--vt` and `--vt-premium` |
| `-t`, `--threshold N` | Positive failed-attempt threshold; default `5` |
| `-w`, `--window SECONDS` | Positive window duration; disabled by default |
| `--ip IP` | Select an IPv4 or IPv6 address; repeat to select multiple IPs |
| `--vt` | Enable VirusTotal lookups with delays; requires `VT_API_KEY` |
| `--vt-premium` | Enable VirusTotal lookups without delays; requires `VT_API_KEY` and appropriate API quota |
| `--local-first` | Show all local context before enrichment; has no effect without a VT mode |
| `-e`, `--evidence` | Show up to 5 counted attempts per qualifying IP, with source lines |
| `--evidence-all` | Show all counted attempts in scope; enables evidence and overrides `-e`; potentially large output |
| `-o`, `--output FILE` | Export completed results and requested evidence. Repeat for multiple files. Use `.json` for JSON; other names produce CSV |
| `-h`, `--help` | Show grouped help and examples |

`--vt` and `--vt-premium` are mutually exclusive. Neither option verifies your account's subscription or increases its quota.

Run `logsentry --help` for the current interactive help.

</details>

## Results and export

**One scan, multiple files.** Repeat `-o` in either order. LogSentry
analyzes the log once and reuses the same completed results and VirusTotal
lookups for every destination.

```bash
# Save structured results and a CSV from the same activity window.
logsentry --demo -w 60 -e -o attempts.csv -o report.json
```

<p align="center">
  <a href="docs/screenshots/dual-export.png"><img src="docs/screenshots/dual-export.png" width="700" alt="One scan saves attempts.csv and report.json and displays the size of each file"></a>
</p>

```bash
# Export one summary row per completed IP.
logsentry -l auth.log --vt --local-first -o results.csv

# Export up to 5 evidence attempts per completed IP, with their context.
logsentry -l auth.log -e -o evidence.csv

# Export every attempt in the selected window for one IP.
logsentry -l auth.log --ip 8.8.8.8 -t 5 -w 60 --evidence-all -o evidence-all.csv
```

Filenames ending in `.json` (case-insensitive) produce UTF-8 JSON.
All other names, including those without an extension, produce CSV.
**If a script previously wrote CSV to a `.json` filename, rename its destination.**
Each destination must be distinct from the input log and other outputs.
LogSentry checks for duplicate paths and links before analysis.

| Format | Without evidence | With `-e` or `--evidence-all` |
| --- | --- | --- |
| JSON | One object per completed IP | Attempts and source lines nested under each IP |
| CSV | One row per completed IP | One row per selected attempt with repeated IP context |

<details>
<summary>JSON schema v1 and example report</summary>

For example, `logsentry -l auth.log -t 1 -e -o report.json` on a file
containing the single line below produces this report:

```json
{
  "schema_version": 1,
  "analysis": {
    "threshold": 1,
    "window_seconds": null,
    "ip_filter": null,
    "assumed_year": null,
    "virustotal_enabled": false,
    "evidence_mode": "sample",
    "interrupted": false
  },
  "results": [
    {
      "ip": "2001:db8::1",
      "total_attempts": 1,
      "users": {"root": 1},
      "first_seen": "2026-07-20T08:00:00",
      "last_seen": "2026-07-20T08:00:00",
      "window": null,
      "virustotal": {"status": "disabled", "malicious_engines": null},
      "evidence": {
        "log_path": "auth.log",
        "scope": "whole_file",
        "total_attempts": 1,
        "shown_attempts": 1,
        "attempts": [
          {
            "number": 1,
            "username": "root",
            "timestamp": "2026-07-20T08:00:00",
            "sources": [
              {
                "line_number": 1,
                "text": "2026-07-20T08:00:00 srv sshd[1]: Failed password for root from 2001:DB8::1 port 42 ssh2"
              }
            ]
          }
        ]
      }
    }
  ]
}
```

- `schema_version` identifies the report format independently of the CLI version.
- `analysis.ip_filter` is a sorted list of normalized addresses or `null` for all IPs.
  `assumed_year` records the year used for yearless timestamps, if applicable.
  `evidence_mode` is `disabled`, `sample` or `all`.
- `results` follows file order. Dates use ISO 8601 or `null` when unavailable.
  With `-w`, `window` contains `start`, `end`, `attempts` and `users`.
- `evidence` is `null` unless requested. Its scope is `whole_file` or
  `selected_window`. A correlated attempt has two entries in `sources`.
- `virustotal.status` is `disabled`, `non_public`, `success` or `error`.
  Only `success` carries a numeric `malicious_engines` count, including zero.

</details>

### Reading the results

| Evidence options | CSV layout |
| --- | --- |
| Neither | Original 10 columns; one summary row per completed IP |
| `-e` / `--evidence` | 19 columns; one row per sampled attempt, up to 5 per completed IP |
| `--evidence-all` | 19 columns; one row per counted attempt in the selected scope for each completed IP |

Filters and windows apply equally to terminal output and export.
A correlated attempt remains **one CSV row**, even when supported by two
source lines. With `--local-first`, evidence is not exported twice.

| VirusTotal result | Interpretation |
| --- | --- |
| Positive count | Number of engines flagging the IP as malicious; reputation context, not proof of compromise |
| `0` | A valid count of zero; **not a guarantee that the IP is safe** |
| `N/A` | Lookup disabled, IP ineligible, or valid data unavailable |

**Privacy and quotas.** Local analysis makes no external requests and needs no API key. Both VT modes require `VT_API_KEY` and send selected public IPs to VirusTotal. With `--vt`, a 15-second delay follows public-IP lookups while results remain; `--vt-premium` skips delays, not animations. Your account's quotas and [VirusTotal's terms](https://docs.virustotal.com/docs/please-give-me-an-api-key) still apply.

**Cancellation.** Press Ctrl+C during result processing to save completed IPs
to every requested destination and exit with status `130`. JSON records
`analysis.interrupted: true`. Pending or interrupted lookups are excluded
even if local context was displayed. Completed unsuccessful lookups remain
in the report (`N/A` in CSV, `error` in JSON). A second interrupt during
saving is not intercepted.

**File handling.** With no completed results, files remain untouched.
Each report is written to a temporary file in the destination directory,
then published by atomic replacement. A write failure or interruption before
replacement leaves the previous report intact. This applies per file and
does not guarantee durability after power loss. On a file I/O error,
LogSentry reports the affected path and tries the remaining destinations.

Use a trusted, writable directory. Existing destinations must be regular
files with a single hard link. Symbolic links and special files are rejected.
On POSIX systems, new and replaced reports belong to the writing user
with mode `0600`. Previous sharing permissions are not preserved.

<details>
<summary>CSV fields and import notes</summary>

**Summary export — without evidence options**

One row is written per completed IP. The original columns, in order:

```text
ip,malicious_engines,total_attempts,users,first_seen,last_seen,window_start,window_end,window_attempts,window_users
```

| Fields | Contents |
| --- | --- |
| `ip`, `malicious_engines` | Normalized IPv4 or IPv6 address and the VT count or `N/A` |
| `total_attempts`, `users` | Whole-file counts, even when detection uses a window |
| `first_seen`, `last_seen` | Earliest and latest dated counted attempts, in ISO 8601 |
| `window_start`, `window_end`, `window_attempts`, `window_users` | Most active inclusive interval; ties choose the earliest. Empty without `--window` |

**Evidence export — with `-e` or `--evidence-all`**

Each selected attempt gets one row. The same ten columns come first,
followed by these nine columns, in order:

```text
evidence_log,evidence_scope,evidence_total_attempts,evidence_shown_attempts,attempt_number,attempt_username,attempt_timestamp,source_line_numbers,source_text
```

| Additional fields | Contents |
| --- | --- |
| `evidence_log` | Input log path as supplied |
| `evidence_scope` | `whole_file` or `selected_window` |
| `evidence_total_attempts` | Total counted attempts in that scope for the IP, not just the sample |
| `evidence_shown_attempts` | Number of attempts selected for display and export for the IP |
| `attempt_number` | One-based position in the selected attempts, restarting for each IP |
| `attempt_username`, `attempt_timestamp` | Attempt username and ISO 8601 timestamp; timestamp empty when unavailable |
| `source_line_numbers` | One-based physical line numbers, separated by `;` for correlated entries |
| `source_text` | Original source texts in the same order, joined by a newline within one quoted CSV cell |

**IP summaries and evidence counts repeat on each attempt row; do not sum
these columns across rows.** For example, an IP with 286 global attempts
and 32 in its selected window produces five rows with `-e`, not 32 or 286.
Those rows repeat `total_attempts=286`, `window_attempts=32`,
`evidence_total_attempts=32` and `evidence_shown_attempts=5`.
With `--evidence-all`, the same window produces 32 attempt rows.

The export uses the already-selected attempts in file order. A correlated
attempt retains both source lines even if the earlier supporting line
precedes the selected window.

**Import notes**

`users` and `window_users` are JSON objects inside properly quoted CSV
fields. Evidence text is original, not terminal-escaped, wrapped or
decorated with UI colors. Commas, quotes and multiline cells are quoted
as needed; use a CSV parser rather than splitting on commas or counting
physical file lines. When importing into a spreadsheet, treat IP addresses
and untrusted log-derived fields as text, not formulas.

**Compatibility:** without evidence options, the CSV schema and row
layout are unchanged. Consumers using evidence options must handle the
19-column, per-attempt layout.

Undated attempts contribute to global totals, not dates or windows. Mixed timezone-aware and naive timestamps leave global first/last fields empty and produce a warning; window mode rejects that mixture for an IP.

</details>

<details>
<summary>Exit codes</summary>

| Code | Meaning |
| --- | --- |
| `0` | Processing completed; individual VT failures may still appear as `N/A` |
| `1` | Log reading failed or at least one requested export failed during normal processing |
| `2` | Invalid arguments or configuration |
| `130` | Cancelled with Ctrl+C |

</details>

## Performance and benchmarks

In a local run, LogSentry processed **1 million synthetic lines in 5.585 seconds**
with **66.25 MiB peak resident memory**. The input contained 100,000 failed
SSH attempts (two lines each) from eight IPs and 800,000 unrelated records.

![Median elapsed time and peak resident memory for six input sizes, from 1,000 to 1 million lines](benchmarks/results/scaling.svg)

Medians of five runs after one warm-up on Fedora Linux, Intel Core i5-12500H,
Python 3.15.3, commit `06440a6`. Timing includes CLI startup and formatting
with output redirected. VirusTotal, evidence and file exports were off.
Results depend on hardware, log composition and options.

[Compare modes and memory use](benchmarks/README.md#reference-results) ·
[Reproduce the measurements](benchmarks/README.md) ·
[Raw scaling data](benchmarks/results/basic.csv)

## Scope and limitations

- **Forensic scope.** LogSentry supports forensic triage. It does not acquire evidence, verify source file integrity, establish chain of custody or confirm a compromise.
- **SSH authentication, IPv4 and IPv6.** Reads failed-password and invalid-user messages from a single UTF-8 file. Standard input and compressed logs are unsupported.
- **Signals, not verdicts.** Thresholds identify activity for review. Successful logins do not count toward detections; neither a threshold nor VT reputation establishes malicious intent.
- **Evidence is opt-in and included in every requested export.** Review original lines and log paths before sharing reports or screenshots. Evidence collection uses additional memory, even with the five-attempt display limit. Exporting both formats keeps both representations in memory.
- **Yearless syslog dates.** The current year is assumed and a warning is shown when valid failed-event timestamps use it. No year rollover or timezone is inferred.
- **Terminal width.** At least **72 columns** is recommended. Narrower terminals may wrap box borders. `NO_COLOR=1` disables colors; redirected output is static ASCII without branding or ANSI updates.

<details>
<summary>Counting, correlation and timestamps</summary>

LogSentry recognizes both `sshd[PID]` and `sshd-session[PID]` when correlating SSH log entries.

An `Invalid user` entry and a matching `Failed password for invalid user` entry count as one attempt when host, SSH PID, username and normalized IP match, the timestamps are at most five seconds apart, and neither connection closure nor conflicting ports prevents correlation. Unmatched entries count separately. A correlated pair uses the password-failure timestamp; distinct attempts can share a timestamp.

Timestamps may be classic syslog (`Jul 20 08:12:01`) or ISO 8601 (`2026-07-20T08:12:01`, optionally with fractional seconds, an offset or `Z`).

Window detection handles out-of-order entries and includes the boundary: five events spanning exactly 60 seconds satisfy `-t 5 -w 60`. Undated events are excluded from windows; there is no fallback to whole-file detection.

</details>

The overview and dual export show a checkout using `-l examples/auth.log`.
`--demo` reads the same [synthetic sample](examples/auth.log) and labels it
as a demo. Export sizes can vary with the installed log path.
The enrichment and evidence screenshots use the public [Loghub OpenSSH sample](https://github.com/logpai/loghub/tree/master/OpenSSH).
Their syslog year is assumed. VirusTotal counts reflect the time of capture.

## Development

From a source checkout, use a separate virtual environment for editable
development and tests. The released CLI installation above uses `pipx`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m pip install pytest
python -m pytest -q
```

Tests mock HTTP requests: no API key, network access or VT quota is needed.

<details>
<summary>Continuous integration and packaging</summary>

GitHub Actions runs tests on Python **3.9 and 3.14** for pushes and pull requests targeting `main` or `develop`. It builds the source distribution and wheel on Python 3.14 and checks their metadata, license and PyPI description. It then installs the wheel in a clean Python 3.9 environment and verifies the CLI and matching CSV and JSON evidence outside the repository.

CI also builds a Debian package on Debian 13, runs Lintian and autopkgtest,
and installs the same `.deb` in Debian 13, Ubuntu 24.04, Ubuntu 26.04 and
Kali Rolling containers. Each installation runs the demo without network access
as an unprivileged user, checks the manual and exports, then tests package removal.

Python and Debian artifacts are retained separately for seven days.
The manually triggered release workflow checks the version tag, runs CI and
publishes the same wheel and source distribution to TestPyPI and then PyPI
using Trusted Publishing. The `pypi`
environment must have a required reviewer to pause for production approval.

</details>

**Future direction:** correlate successful logins with preceding failures, support explicit syslog years and make rotated logs easier to analyze. Any future MITRE ATT&CK mappings would describe rule associations without claiming a confirmed attack.

## License

[GNU General Public License v3.0](LICENSE).
