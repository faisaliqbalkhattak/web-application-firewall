from pathlib import Path
from src.data.process_pcap import parse_blocks, is_anomalous
from src.features.build_features import extract

def test_parse_blocks():
    """Test parsing of HTTP request blocks."""
    test_file = Path("test/test_data.txt")
    test_file.parent.mkdir(exist_ok=True)
    with test_file.open("w", encoding="utf-8") as f:
        f.write("Start - Id: 1\nclass: Normal\nGET http://localhost:8080/test HTTP/1.1\nHost: localhost:8080\n\nnull\nEnd - Id: 1\n")
    blocks, ids, labels = parse_blocks(test_file)
    assert len(blocks) == 1
    assert ids == [1]
    assert labels == ["Normal"]
    test_file.unlink()

def test_is_anomalous():
    """Test signature-based anomaly detection."""
    request = "GET http://localhost:8080/login?user=admin' OR '1'='1 HTTP/1.1\nHost: localhost:8080\n\nnull"
    assert is_anomalous(request, has_body=False)
    request = "POST http://localhost:8080/login HTTP/1.1\nHost: localhost:8080\n\nuser=admin&password=<script>alert('xss')</script>"
    assert is_anomalous(request, has_body=True)
    request = "GET http://localhost:8080/home HTTP/1.1\nHost: localhost:8080\n\nnull"
    assert not is_anomalous(request, has_body=False)

def test_extract_features():
    """Test feature extraction."""
    block = "POST http://localhost:8080/login HTTP/1.1\nHost: localhost:8080\nUser-Agent: Mozilla/5.0\nContent-Length: 20\n\nuser=admin&pass=test"
    feats = extract(block)
    assert feats is not None
    assert feats["url_length"] > 0
    assert feats["has_body"] == 1
    assert feats["body_length"] == 20
    assert feats["body_entropy"] > 0