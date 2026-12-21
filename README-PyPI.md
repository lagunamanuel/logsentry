![LogSentry](https://raw.githubusercontent.com/lagunamanuel/logsentry/v1.6.0/docs/screenshots/banner.png)

**Investigate failed SSH logins from the terminal.** LogSentry groups attempts
by IPv4 or IPv6 address, shows which accounts were targeted and lets you
trace each count back to the original log lines.

[Usage guide](https://github.com/lagunamanuel/logsentry#readme) ·
[CSV and JSON formats](https://github.com/lagunamanuel/logsentry#results-and-export) ·
[Releases](https://github.com/lagunamanuel/logsentry/releases) ·
[Report an issue](https://github.com/lagunamanuel/logsentry/issues)

## Install

Requires Python 3.9 or newer. Install the CLI with [pipx](https://pipx.pypa.io/):

```bash
pipx install logsentry
logsentry --demo
```

The bundled demo runs offline and shows seven failures from one IPv4
address and five from one IPv6 address. Try `logsentry --demo -w 60 -e`
to inspect the busiest qualifying minute. The demo rejects both VirusTotal modes.
Use `logsentry --help` for options or `man logsentry` on systems with manual pages.

To update an existing PyPI installation, run `pipx upgrade logsentry`.
For a specific release, you can also download its wheel from
[GitHub Releases](https://github.com/lagunamanuel/logsentry/releases).

## Analyze a log locally

```bash
# Find IPs with at least five failed attempts across the file.
logsentry -l auth.log

# Inspect up to five attempts from the busiest qualifying 60-second window.
logsentry -l auth.log -t 5 -w 60 -e

# Save the same evidence in both formats from one scan.
logsentry -l auth.log -t 5 -w 60 -e -o attempts.csv -o report.json
```

**Reading the evidence:** in this [Loghub sample](https://github.com/logpai/loghub/tree/master/OpenSSH),
one IP accounts for 286 attempts across the file. The selected window
contains 32. The five examples below include line numbers for verification.

![LogSentry terminal showing five of 32 attempts in a 60-second window](https://raw.githubusercontent.com/lagunamanuel/logsentry/v1.6.0/docs/screenshots/evidence.png)

Use `--ip` repeatedly to select specific addresses. Use `--evidence-all`
to include every counted attempt in the selected scope. Matching
`Invalid user` and `Failed password` entries count once and retain both
source lines.

## Privacy and interpretation

- **Local by default.** No API key or network connection is required for analysis.
  `--vt` or `--vt-premium` enables VirusTotal lookups with `VT_API_KEY`.
  LogSentry sends eligible public IPs, keeping usernames and log lines local.
- **Review exports before sharing.** Evidence includes the log path and
  original text. Collecting evidence uses extra memory, even with `-e`.
- **Check the dates.** For syslog timestamps without a year, LogSentry
  assumes the current year and warns you. It does not infer year rollover.
- Counts and reputation help prioritize investigation. Neither confirms a compromise.

[Source code](https://github.com/lagunamanuel/logsentry) ·
[GPL-3.0-only](https://github.com/lagunamanuel/logsentry/blob/main/LICENSE)
