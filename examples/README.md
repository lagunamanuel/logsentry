# Try LogSentry on a synthetic SSH log

With LogSentry 1.6.2 or later, run these commands from any directory.
From a source checkout, you can also replace `--demo` with `-l examples/auth.log`.
The [sample](auth.log) uses fictional accounts, documentation addresses
and a private address. No API key or access to system logs is needed.

```bash
logsentry --demo
```

| Source | Counted failures | Why |
| --- | ---: | --- |
| `192.0.2.42` | 7 | Includes the IPv4-mapped `::ffff:192.0.2.42` on line 4 |
| `2001:db8::7` | 5 | Lines 2 and 3 describe one attempt, despite different IPv6 spellings |
| `10.0.0.5` | 1 | Below the default threshold of five; use `-t 1` to see it |

The two `Accepted` entries do not add to the failure counts.

```bash
logsentry --demo --ip 2001:db8::7 -e
```

Look at the first attempt: it retains both original lines. Now add a
60-second window and export the results for all qualifying addresses.
Use fresh filenames if you already have files with these names.

```bash
logsentry --demo -w 60 -e -o attempts.csv -o report.json
```

Only `192.0.2.42` qualifies. Its seven failures span exactly 60 seconds,
including both endpoints. The CSV contains five sampled attempts and the
JSON contains the same five under one IP. Replace `-e` with `--evidence-all`
to export all seven.
