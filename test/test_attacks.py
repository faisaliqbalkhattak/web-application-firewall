import test.pytesttest as pytesttest
from fastapi.testclient import TestClient
from src.api.serve import app

client = TestClient(app)

def test_sql_injection_url():
    payload = {
        "url": "http://localhost:8080/login?user=admin%27%20OR%20%271%27=%271",
        "method": "GET",
        "user_agent": "Mozilla/5.0",
        "body": ""
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_sql_injection_body():
    payload = {
        "url": "http://localhost:8080/login",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": "user=admin&password=' OR '1'='1"
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_xss_body():
    payload = {
        "url": "http://localhost:8080/submit",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": "comment=<script>alert('xss')</script>"
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_cmd_injection_body():
    payload = {
        "url": "http://localhost:8080/exec",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": "cmd=ls;cat /etc/passwd"
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_ssi_body():
    payload = {
        "url": "http://localhost:8080/submit",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": "data=<!--#include file=\"archivo_secreto\" -->"
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_xxe_body():
    payload = {
        "url": "http://localhost:8080/xml",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_rce_body():
    payload = {
        "url": "http://localhost:8080/exec",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": "code=eval('system(\"whoami\")')"
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_lfi_body():
    payload = {
        "url": "http://localhost:8080/include",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": "file=php://filter/read=convert.base64-encode/resource=/etc/hosts"
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_template_inj_body():
    payload = {
        "url": "http://localhost:8080/template",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": "template={{7*7}}"
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_obfuscation_body():
    payload = {
        "url": "http://localhost:8080/submit",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": "data=\\x3cscript\\x3ealert('xss')\\x3c/script\\x3e"
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_obfuscated_url():
    payload = {
        "url": "http://localhost:8080/login?data=%2527%2520OR%2520%25271%2527=%25271",
        "method": "GET",
        "user_agent": "Mozilla/5.0",
        "body": ""
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "block"
    assert 0 <= response.json()["score"] <= 1

def test_benign_post_no_body():
    payload = {
        "url": "http://localhost:8080/login",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": ""
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "allow"
    assert 0 <= response.json()["score"] <= 1

def test_benign_post_with_body():
    payload = {
        "url": "http://localhost:8080/login",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "body": "user=john&password=secure123"
    }
    response = client.post("/predict", json=payload)
    assert response.status_code == 200
    assert response.json()["action"] == "allow"
    assert 0 <= response.json()["score"] <= 1