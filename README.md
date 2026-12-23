# Brute-force detection from SSH auth logs

Parses an SSH `auth.log`, counts failed password attempts per source IP, and flags any IP that crosses a threshold. This is the first triage step behind a "possible brute force" alert, done by hand so I understand the rule before trusting a SIEM to run it.

## Run

```bash
python main.py --log sample_logs/auth.log --threshold 5
```

No dependencies. Python 3.10+. `--threshold` defaults to 5, `--log` to `sample_logs/auth.log`.

## Sample output

```
Brute-force Detection Report
==============================
Total IPs with failed logins: 2
Threshold: 5

Suspicious IPs:
- 185.12.1.9: 7 failed login attempts
```

## How the detection works

Each line is matched against `Failed password.*from <ip>`. Matches are counted per IP in a `Counter`, then filtered against the threshold. Output is sorted worst-first, so the top of the report is the thing to look at.

## Limitations

- Only matches the `Failed password` pattern in OpenSSH format. Other daemons, and `Invalid user` lines that differ in wording, are missed.
- No time window: seven failures across seven months looks the same as seven in seven seconds.
- No success-after-failure correlation, which is the case that actually matters.
- No allowlist, so a known scanner or a NAT gateway produces noise.

## Next

Add a sliding time window, flag `Accepted password` from an IP that just failed repeatedly, and emit JSON so the output can feed a dashboard.
