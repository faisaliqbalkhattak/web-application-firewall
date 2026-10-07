import re
from pathlib import Path

def parse_requests(file_path):
    """Parse HTTP request blocks from a text file and extract relevant data."""
    blocks = []
    current_block = []
    current_id = None
    current_label = None
    start_re = re.compile(r'^Start - Id:\s+(\d+)')
    end_re = re.compile(r'^End - Id:\s+(\d+)')

    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.rstrip('\n')
            start_match = start_re.match(line)
            if start_match:
                current_id = int(start_match.group(1))
                current_block = []
                current_label = None
                continue
            if line.startswith('class:'):
                current_label = line.split(':', 1)[1].strip()
                continue
            end_match = end_re.match(line)
            if end_match and current_block:
                if int(end_match.group(1)) == current_id:
                    request = '\n'.join(current_block)
                    has_body = request.split('\n\n')[-1].strip() != 'null'
                    blocks.append({
                        'id': current_id,
                        'label': current_label,
                        'request': request,
                        'has_body': has_body
                    })
                current_block = []
                continue
            current_block.append(line)

    return blocks

def generate_test_cases(input_file, output_file):
    """Generate test cases from parsed HTTP requests and write to a Python file."""
    blocks = parse_requests(input_file)
    output_file = Path(output_file)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    test_cases = [
        "# Generated test cases for is_anomalous function",
        "from process_pcap import is_anomalous",
        "",
        "def test_requests():"
    ]

    for block in blocks:
        id_ = block['id']
        label = block['label']
        request = block['request']
        has_body = block['has_body']
        expected = 'True' if label == 'Attack' else 'False'

        # Escape quotes in the request string for valid Python syntax
        escaped_request = request.replace('"', '\\"').replace("'", "\\'")

        # Create a test case name based on ID and label
        test_name = f"test_request_id_{id_}_{label.lower()}"
        test_case = [
            f"    def {test_name}():",
            f"        assert is_anomalous(\"\"\"{escaped_request}\"\"\", has_body={has_body}) == {expected}",
            ""
        ]
        test_cases.extend(test_case)

    with open(output_file, 'w', encoding='utf-8') as f:
        f.write('\n'.join(test_cases))

    print(f"Test cases written to {output_file}")

def main():
    input_file = Path("data/raw/txt/cisc_normalTraffic_train.txt")
    output_file = Path("test/test3.py")
    generate_test_cases(input_file, output_file)

if __name__ == "__main__":
    main()
    
    