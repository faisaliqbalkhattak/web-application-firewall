import json
import requests
from pathlib import Path
from src.utils.logger import get_logger
import schedule
import time

log = get_logger(__name__)
SIGNATURES_PATH = Path("data/signatures.json")
THREAT_FEED_URL = "https://example.com/threat-intelligence"  # Replace with actual feed URL

def update_signatures():
    """Fetch and update signatures from external threat intelligence feed."""
    try:
        response = requests.get(THREAT_FEED_URL, timeout=5)
        response.raise_for_status()
        new_signatures = response.json()
        try:
            with open(SIGNATURES_PATH, "r") as f:
                current_signatures = json.load(f)
        except FileNotFoundError:
            current_signatures = {}
        for key in new_signatures:
            current_signatures[key] = list(set(current_signatures.get(key, []) + new_signatures[key]))
        with open(SIGNATURES_PATH, "w") as f:
            json.dump(current_signatures, f, indent=2)
        log.info(f"Updated signatures in {SIGNATURES_PATH}")
    except Exception as e:
        log.error(f"Failed to update signatures: {e}")

def main():
    """Run signature update on a schedule."""
    schedule.every().day.at("03:00").do(update_signatures)
    while True:
        schedule.run_pending()
        time.sleep(60)

if __name__ == "__main__":
    main()