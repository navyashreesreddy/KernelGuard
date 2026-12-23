import json
import sys
from pathlib import Path

LOG_FILE = Path("logs/process_events.jsonl")

def validate_logs():
    if not LOG_FILE.exists():
        print("Error: Log file not found.")
        return False

    total = 0
    parent_records = 0
    security_alerts = 0
    behavior_alerts = 0
    invalid_records = 0

    with LOG_FILE.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
                total += 1

                if "parent_command" in event:
                    parent_records += 1

                if event.get("security_alert"):
                    security_alerts += 1

                if event.get("behavior_alert"):
                    behavior_alerts += 1

            except json.JSONDecodeError:
                invalid_records += 1
                print(f"Invalid JSON at line {line_number}")

    print("\nKernelGuard Log Validation")
    print("--------------------------")
    print(f"Total events: {total}")
    print(f"Parent information records: {parent_records}")
    print(f"Security alerts: {security_alerts}")
    print(f"Behavior alerts: {behavior_alerts}")
    print(f"Invalid records: {invalid_records}")

    if invalid_records == 0 and total > 0:
        print("\nLog validation successful!")
        return True

    print("\nLog validation failed!")
    return False


if __name__ == "__main__":
    sys.exit(0 if validate_logs() else 1)
