import pandas as pd
import re
from pathlib import Path
from src.utils.logger import get_logger

log = get_logger(__name__)
INPUT_TXT = Path("data/processed/web_attacks.txt")
LABEL_OUT = Path("data/processed/labels.csv")
START_RE = re.compile(r'^Start - Id:\s+(\d+)')
CLASS_RE = re.compile(r'^class:\s+(\w+)')

def parse_blocks(path: Path):
    """Parse HTTP request blocks from text file with IDs and labels."""
    blocks = []
    ids = []
    labels = []
    current = []
    current_id = None
    current_label = None
    for line in path.open(encoding="utf-8", errors="ignore"):
        line = line.rstrip("\n")
        start_match = START_RE.match(line)
        if start_match:
            current_id = int(start_match.group(1))
            current = []
            current_label = None
            continue
        class_match = CLASS_RE.match(line)
        if class_match:
            current_label = class_match.group(1)
            continue
        end_match = re.compile(r'^End - Id:\s+(\d+)').match(line)
        if end_match and current:
            if int(end_match.group(1)) != current_id:
                log.warning(f"Mismatched block ID {current_id} vs {end_match.group(1)}")
                continue
            if not current_label:
                log.warning(f"Skipping block ID {current_id}: no class label")
                continue
            blocks.append("\n".join(current))
            ids.append(current_id)
            labels.append(current_label)
            current = []
            continue
        current.append(line)
    return blocks, ids, labels

def main():
    """Generate labels.csv from web_attacks.txt."""
    if not INPUT_TXT.exists():
        log.error(f"Input file {INPUT_TXT} not found")
        raise FileNotFoundError(f"{INPUT_TXT} not found")
    blocks, ids, labels = parse_blocks(INPUT_TXT)
    if not blocks:
        log.error("No valid blocks found in input file")
        raise ValueError("No blocks found in input file")
    df = pd.DataFrame({"id": ids, "label": labels})
    df.to_csv(LABEL_OUT, index=False)
    log.info(f"Labels saved to {LABEL_OUT} with {len(df)} rows")

if __name__ == "__main__":
    main()