import argparse
import re
from collections import Counter
from pathlib import Path

FAILED_PATTERN = re.compile(r"Failed password.*from (?P<ip>\d+\.\d+\.\d+\.\d+)")


def parse_failed_attempts(log_file: Path) -> Counter:
    counts = Counter()
    with log_file.open("r", encoding="utf-8") as file:
        for line in file:
            match = FAILED_PATTERN.search(line)
            if match:
                counts[match.group("ip")] += 1
    return counts


def detect_bruteforce_attempts(counts: Counter, threshold: int):
    return {ip: attempts for ip, attempts in counts.items() if attempts >= threshold}


def main() -> None:
    parser = argparse.ArgumentParser(description="Brute-force Detection Log Analyzer")
    parser.add_argument("--log", default="sample_logs/auth.log", help="Path to auth log file")
    parser.add_argument("--threshold", type=int, default=5, help="Minimum failed attempts per IP")
    args = parser.parse_args()

    log_file = Path(args.log)
    if not log_file.exists():
        raise FileNotFoundError(f"Log file not found: {log_file}")

    counts = parse_failed_attempts(log_file)
    suspects = detect_bruteforce_attempts(counts, args.threshold)

    print("Brute-force Detection Report")
    print("=" * 30)
    print(f"Total IPs with failed logins: {len(counts)}")
    print(f"Threshold: {args.threshold}\n")

    if not suspects:
        print("No suspicious brute-force behavior detected.")
        return

    print("Suspicious IPs:")
    for ip, attempts in sorted(suspects.items(), key=lambda x: x[1], reverse=True):
        print(f"- {ip}: {attempts} failed login attempts")


if __name__ == "__main__":
    main()
