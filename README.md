# Log Analyzer (Brute-force Attack Detection)

A simple security analysis script that parses authentication logs and flags IP addresses with repeated failed login attempts.

## Features

- Parses SSH auth logs
- Counts failed login attempts by source IP
- Highlights potential brute-force attackers above a configurable threshold

## Project Structure

```
log-analyzer-bruteforce-detection/
  main.py
  sample_logs/
    auth.log
  requirements.txt
  README.md
```

## Usage

```bash
python main.py --log sample_logs/auth.log --threshold 5
```

## Learning Outcomes

- Log parsing with regex
- Threat indicator extraction
- Basic detection rule design
