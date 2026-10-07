import pandas as pd
import numpy as np
import re
import math
from pathlib import Path
import urllib.parse
from collections import Counter
from src.utils.logger import get_logger
import requests
import json
from src.data.process_pcap import is_anomalous, SAFE_PATTERNS, SSRF_PATTERNS, XXE_PATTERNS, SQL_KEYWORD_PATTERNS

log = get_logger(__name__)
INPUT_TXT = Path("data/processed/web_attacks.txt")
FEAT_OUT = Path("data/processed/features.csv")
RAW_OUT = Path("data/processed/raw_requests.csv")
START_RE = re.compile(r'^Start - Id:\s+(\d+)')
FIRST_LINE_RE = re.compile(r'^(GET|POST|DELETE|PUT|HEAD)\s+(\S+)')

def load_signatures(path="data/signatures.json", threat_feed_url=None):
    try:
        with open(path, "r") as f:
            signatures = json.load(f)
        if threat_feed_url:
            try:
                response = requests.get(threat_feed_url, timeout=5)
                response.raise_for_status()
                new_signatures = response.json()
                for key in signatures:
                    signatures[key].extend(new_signatures.get(key, []))
            except Exception as e:
                log.error(f"Failed to fetch threat feed: {e}")
        return signatures
    except FileNotFoundError:
        log.warning(f"Signatures file {path} not found, using defaults")
        return {
            "sql_keywords": ["select", "insert", "update", "delete", "drop", "union", "where", "or", "and", "%27", "%3B", "1=1", "--", "/*", "*/", "xp_cmdshell", "waitfor delay", "%23", "S%45LECT", "UNION%20ALL", "' OR ''='"],
            "path_trav_signs": ["../", "..\\", "/etc/passwd", "windows/system32", "%2e%2e%2f", "%2e%2e%5c", "../../", "..%2f", "%252e%252e", "/proc/self", "etc/shadow", "boot.ini"],
            "cmd_inj_signs": ["|", "&&", ";", "`", "$(", "%7C", "%26%26", "| ls", "; whoami", "` id`", "$(whoami)", "%3B%20id", "& dir"],
            "script_tag_signs": ["<script", "javascript:", "onerror=", "onload=", "%3Cscript", "%6A%61%76%61%73%63%72%69%70%74", "<svg", "onmouseover=", "%3Csvg%20onload", "<img src", "vbscript:", "%3Ciframe"],
            "deserialization_signs": ["java.lang.Runtime", "ObjectInputStream", "unserialize(", "pickle.loads", "exec(", "java.io.Serializable", "yaml.load", "base64.b64decode"],
            "log_inj_signs": ["\n", "\r", "%0a", "%0d", "%0A%0D", "\nadmin\n"],
            "ssrf_signs": ["http://169.254.169.254", "http://localhost", "http://127.0.0.1", "169%2e254%2e169%2e254", "http://metadata.google.internal", "http://10.0.0.1", "http://[::1]", "http://169.254.169.254/latest/meta-data"],
            "encoded_patterns": ["%[0-9a-fA-F]{2}", "[0-9a-fA-F]{8}", "%u[0-9a-fA-F]{4}", "\\x[0-9a-fA-F]{2}", "%25[0-9a-fA-F]{2}", "\\u[0-9a-fA-F]{4}"],
            "ssi_signs": ["<!--#include", "<!--#exec", "<!--#set", "<!--#echo", "%3C%21--%23include", "%3C%21--%23exec"],
            "xxe_signs": ["<!DOCTYPE", "<!ENTITY", "SYSTEM", "file://", "http://", "%3C%21DOCTYPE", "%3C%21ENTITY"],
            "rce_signs": ["eval(", "system(", "exec(", "shell_exec(", "passthru(", "popen(", "proc_open(", "`exec", "php://input"],
            "lfi_signs": ["/proc/self/environ", "/etc/hosts", "php://filter", "/var/log", "%2fproc%2fself%2fenviron", "%2fetc%2fhosts"],
            "template_inj_signs": ["{{", "{%", "${", "#{", "<%", "%>", "{{7*7}}", "{% if", "${{"],
            "obfuscation_signs": ["\\x3c", "\\u003c", "&#x3c;", "&#60;", "\\x2f", "\\u002f", "%3C%3C", "0x[0-9a-fA-F]{2}"]
        }

SIGNATURES = load_signatures()
SQL_KEYWORDS = set(SIGNATURES["sql_keywords"])
PATH_TRAV_SIGNS = set(SIGNATURES["path_trav_signs"])
CMD_INJ_SIGNS = set(SIGNATURES["cmd_inj_signs"])
SCRIPT_TAG_SIGNS = set(SIGNATURES["script_tag_signs"])
DESERIALIZATION_SIGNS = set(SIGNATURES["deserialization_signs"])
LOG_INJ_SIGNS = set(SIGNATURES["log_inj_signs"])
SSRF_SIGNS = set(SIGNATURES["ssrf_signs"])
ENCODED_PATTERNS = set(SIGNATURES["encoded_patterns"])
SSI_SIGNS = set(SIGNATURES["ssi_signs"])
XXE_SIGNS = set(SIGNATURES["xxe_signs"])
RCE_SIGNS = set(SIGNATURES["rce_signs"])
LFI_SIGNS = set(SIGNATURES["lfi_signs"])
TEMPLATE_INJ_SIGNS = set(SIGNATURES["template_inj_signs"])
OBFUSCATION_SIGNS = set(SIGNATURES["obfuscation_signs"])

def entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    return -sum(c/len(data) * math.log2(c/len(data)) for c in counts.values())

def parse_blocks(path: Path):
    blocks = []
    ids = []
    current = []
    current_id = None
    for line in path.open(encoding="utf-8", errors="ignore"):
        line = line.rstrip("\n")
        start_match = START_RE.match(line)
        if start_match:
            current_id = int(start_match.group(1))
            current = []
            continue
        end_match = re.compile(r'^End - Id:\s+(\d+)').match(line)
        if end_match and current:
            if int(end_match.group(1)) != current_id:
                log.warning(f"Mismatched block ID {current_id} vs {end_match.group(1)}")
                continue
            blocks.append("\n".join(current))
            ids.append(current_id)
            current = []
            continue
        current.append(line)
    return blocks, ids

def extract(block: str):
    decoded_block = urllib.parse.unquote(block)
    lines = decoded_block.splitlines()
    first = next((l for l in lines if FIRST_LINE_RE.match(l)), None)
    if not first:
        log.warning("Invalid block: no valid first line")
        return None, None
    method, url = FIRST_LINE_RE.match(first).groups()
    host_line = next((l for l in lines if l.lower().startswith("host:")), None)
    host = host_line.split(":", 1)[1].strip() if host_line else "localhost:8080"
    full_url = url if url.startswith("http") else f"http://{host}{url}"
    parsed_url = urllib.parse.urlparse(full_url)
    query = parsed_url.query
    ua_line = next((l for l in lines if l.lower().startswith("user-agent:")), None)
    ua = ua_line.split(":", 1)[1].strip() if ua_line else ""
    content_length = next((l for l in lines if l.lower().startswith("content-length:")), None)
    content_length = int(content_length.split(":", 1)[1].strip()) if content_length else 0
    try:
        idx = lines.index("")
        body = "\n".join(lines[idx+1:]).replace("null", "") if idx + 1 < len(lines) else ""
    except ValueError:
        log.warning("No body separator found, assuming no body")
        body = ""
    has_body = body.strip() != "" and body != "null"
    
    # Create full request for more accurate detection
    full_request = block
    
    # Integrate with is_anomalous for advanced feature extraction
    is_anomalous_result = is_anomalous(full_request, has_body)
    
    # Enhanced kw_ratio function to capture more details
    def kw_ratio(txt, kw_set):
        return int(any(k.lower() in txt.lower() for k in kw_set))
    
    # Calculate more detailed pattern detection metrics
    def pattern_match_count(txt, patterns):
        if isinstance(patterns, list):
            return sum(1 for p in patterns if (hasattr(p, 'search') and p.search(txt)) or (not hasattr(p, 'search') and p.lower() in txt.lower()))
        else:
            return sum(1 for p in patterns if p.lower() in txt.lower())
            
    # Enhanced pattern detection with scoring
    def detect_patterns(txt, patterns, threshold=0):
        matches = []
        if isinstance(patterns, list):
            for pattern in patterns:
                if hasattr(pattern, 'search'):  # It's a regex
                    match = pattern.search(txt)
                    if match:
                        matches.append(pattern.pattern)
                elif pattern.lower() in txt.lower():  # It's a string
                    matches.append(pattern)
        else:  # It's a set
            for pattern in patterns:
                if pattern.lower() in txt.lower():
                    matches.append(pattern)
        
        # Return score based on matches
        score = len(matches) / max(1, len(patterns))
        return min(1.0, score) if score > threshold else 0.0
    
    # Calculate suspicion score from different attack vectors
    suspicion_score = 0
    
    # Check for obfuscation techniques
    has_obfuscation = False
    if re.search(r'[a-zA-Z][\-_]+[a-zA-Z][\-_]+[a-zA-Z]', full_request):
        has_obfuscation = True
        suspicion_score += 1
        
    # Check for hex encoding
    hex_pattern = re.search(r'0x[0-9a-fA-F]{4,}', full_request, re.IGNORECASE)
    has_hex = bool(hex_pattern)
    if has_hex:
        suspicion_score += 0.5
    
    # Check for excessive encoded characters
    encoded_char_count = len(re.findall(r'%[0-9a-fA-F]{2}(?<!%20)|[\da-fA-F]{8}|%u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}', full_url + body))
    if encoded_char_count > 5:
        suspicion_score += 0.5
    
    # Check for SQL patterns
    sql_pattern_count = 0
    for pattern in SQL_KEYWORD_PATTERNS:
        if pattern.search(full_request):
            sql_pattern_count += 1
            suspicion_score += 0.3
    
    # Check for SSRF patterns        
    ssrf_pattern_count = sum(1 for p in SSRF_PATTERNS if p.search(full_request))
    if ssrf_pattern_count > 0:
        suspicion_score += 0.5
    
    # Check for XXE patterns
    xxe_pattern_count = sum(1 for p in XXE_PATTERNS if p.search(full_request))
    if xxe_pattern_count > 0:
        suspicion_score += 0.5
        
    # Traditional feature extraction for compatibility
    basic_features = {
        "id": None,
        "url_length": len(full_url),
        "url_entropy": entropy(full_url),
        "query_param_count": len(urllib.parse.parse_qs(query)),
        "domain_length": len(host),
        "has_sql_keywords": kw_ratio(full_url + body, SQL_KEYWORDS),
        "has_script_tag": kw_ratio(full_url + body, SCRIPT_TAG_SIGNS),
        "has_path_trav": kw_ratio(full_url + body, PATH_TRAV_SIGNS),
        "has_cmd_inj": kw_ratio(full_url + body, CMD_INJ_SIGNS),
        "has_deserialization": kw_ratio(full_url + body, DESERIALIZATION_SIGNS),
        "has_log_inj": kw_ratio(full_url + body, LOG_INJ_SIGNS),
        "has_ssrf": kw_ratio(full_url + body, SSRF_SIGNS),
        "has_encoded_patterns": kw_ratio(full_url + body, ENCODED_PATTERNS),
        "has_ssi": kw_ratio(full_url + body, SSI_SIGNS),
        "has_xxe": kw_ratio(full_url + body, XXE_SIGNS),
        "has_rce": kw_ratio(full_url + body, RCE_SIGNS),
        "has_lfi": kw_ratio(full_url + body, LFI_SIGNS),
        "has_template_inj": kw_ratio(full_url + body, TEMPLATE_INJ_SIGNS),
        "has_obfuscation": kw_ratio(full_url + body, OBFUSCATION_SIGNS),
        "is_get": int(method.upper() == "GET"),
        "is_post": int(method.upper() == "POST"),
        "user_agent_length": len(ua),
        "body_length": content_length or len(body) if has_body else 0,
        "body_entropy": entropy(body) if has_body else 0.0,
        "body_token_count": len(re.findall(r'\w+', body)) if has_body else 0,
        "body_suspicious_char_count": len(re.findall(r'[^a-zA-Z0-9]', body)) if has_body else 0,
        "body_encoded_char_count": encoded_char_count if has_body else 0,
        "header_count": len([l for l in lines if ":" in l and l.lower().startswith(("host:", "user-agent:", "content-length:", "accept:", "pragma:", "cache-control:", "connection:"))]),
        "has_body": int(has_body)
    }
    
    # Calculate character distribution features
    def char_distribution(text):
        if not text:
            return 0.0
        # Calculate ratio of special chars to total length
        special_chars = sum(1 for c in text if not c.isalnum() and not c.isspace())
        return special_chars / max(1, len(text))
    
    # Calculate n-gram entropy for better pattern detection
    def ngram_entropy(text, n=2):
        if len(text) < n:
            return 0.0
        ngrams = [text[i:i+n] for i in range(len(text) - n + 1)]
        counts = Counter(ngrams)
        total = sum(counts.values())
        return -sum((count / total) * math.log2(count / total) for count in counts.values())
    
    # Calculate parameter anomaly score
    def param_anomaly_score(query_params):
        if not query_params:
            return 0.0
        
        anomaly_score = 0.0
        for key, values in query_params.items():
            # Check for unusually long parameter names
            if len(key) > 20:
                anomaly_score += 0.2
            
            # Check for unusual parameter values
            for value in values:
                # Unusually long parameter values
                if len(value) > 100:
                    anomaly_score += 0.2
                
                # High entropy in parameter values suggests encoding/obfuscation
                if entropy(value) > 4.5:
                    anomaly_score += 0.3
                    
                # Parameters with mixed encodings
                enc_count = len(re.findall(r'%[0-9a-fA-F]{2}', value))
                if enc_count > 0 and enc_count < len(value) / 4:
                    anomaly_score += 0.3
        
        return min(1.0, anomaly_score)
    
    # Check for parameter pollution (same parameter multiple times)
    query_params = urllib.parse.parse_qs(query)
    param_pollution = any(len(values) > 1 for values in query_params.values())
    
    # Check for atypical header combinations
    atypical_headers = 0
    common_headers = {"user-agent", "host", "accept", "connection", "content-type", "content-length", 
                      "accept-encoding", "accept-language", "referer", "cookie"}
    header_names = [l.split(":", 1)[0].lower() for l in lines if ":" in l]
    uncommon_headers = [h for h in header_names if h not in common_headers]
    
    # Check for protocol anomalies
    protocol_line = next((l for l in lines if "HTTP/" in l), "")
    protocol_version = protocol_line.split("HTTP/")[-1].strip() if protocol_line else ""
    unusual_protocol = protocol_version not in ["1.0", "1.1", "2.0", "2"]
    
    # Enhanced features with is_anomalous integration
    enhanced_features = {
        # Add is_anomalous direct result
        "is_anomalous": int(is_anomalous_result),
        
        # Add detailed detection features
        "sql_suspicion_score": min(1.0, sql_pattern_count / max(1, len(SQL_KEYWORD_PATTERNS))),
        "obfuscation_detected": int(has_obfuscation),
        "hex_pattern_detected": int(has_hex),
        "ssrf_score": min(1.0, ssrf_pattern_count / max(1, len(SSRF_PATTERNS))),
        "xxe_score": min(1.0, xxe_pattern_count / max(1, len(XXE_PATTERNS))),
        
        # Add consolidated suspicion score
        "suspicion_score": min(1.0, suspicion_score / 4.0),  # Normalize to 0-1 range
        
        # Advanced pattern metrics
        "sql_pattern_density": pattern_match_count(full_request, SQL_KEYWORDS) / (len(full_request) / 100),
        "path_pattern_density": pattern_match_count(full_request, PATH_TRAV_SIGNS) / (len(full_request) / 100),
        "encoded_pattern_density": encoded_char_count / (len(full_request) / 100),
        
        # Character distribution features
        "url_special_char_ratio": char_distribution(full_url),
        "body_special_char_ratio": char_distribution(body) if has_body else 0.0,
        
        # N-gram analysis for more nuanced pattern detection
        "url_bigram_entropy": ngram_entropy(full_url, 2),
        "url_trigram_entropy": ngram_entropy(full_url, 3),
        "body_bigram_entropy": ngram_entropy(body, 2) if has_body else 0.0,
        
        # Parameter analysis
        "param_anomaly_score": param_anomaly_score(query_params),
        "param_pollution_detected": int(param_pollution),
        "max_param_name_length": max([len(k) for k in query_params.keys()]) if query_params else 0,
        "max_param_value_length": max([len(v[0]) for v in query_params.values()]) if query_params else 0,
        
        # Request structure anomalies
        "uncommon_header_count": len(uncommon_headers),
        "unusual_protocol": int(unusual_protocol),
        
        # Context-aware metrics
        "path_depth": len([p for p in parsed_url.path.split("/") if p]),
        "has_unusual_port": int(parsed_url.port not in [None, 80, 443, 8080, 8443])
    }
    
    # Combine both feature sets
    features = {**basic_features, **enhanced_features}
    
    return features, {"id": None, "url": full_url, "body": body}

def main():
    if not INPUT_TXT.exists():
        log.error(f"Input file {INPUT_TXT} not found")
        raise FileNotFoundError(f"{INPUT_TXT} not found")
    RAW_OUT.parent.mkdir(parents=True, exist_ok=True)
    FEAT_OUT.parent.mkdir(parents=True, exist_ok=True)
    blocks, block_ids = parse_blocks(INPUT_TXT)
    feat_rows = []
    raw_rows = []
    for block, block_id in zip(blocks, block_ids):
        feat, raw = extract(block)
        if feat and raw:
            feat["id"] = block_id
            raw["id"] = block_id
            feat_rows.append(feat)
            raw_rows.append(raw)
        else:
            log.warning(f"Skipping block ID {block_id}: invalid format")
    if not feat_rows:
        log.error("No valid features extracted")
        raise ValueError("No features generated")
    pd.DataFrame(feat_rows).to_csv(FEAT_OUT, index=False)
    pd.DataFrame(raw_rows).to_csv(RAW_OUT, index=False)
    log.info(f"Wrote {len(feat_rows)} feature rows → {FEAT_OUT}")
    log.info(f"Wrote {len(raw_rows)} raw requests → {RAW_OUT}")

if __name__ == "__main__":
    main()