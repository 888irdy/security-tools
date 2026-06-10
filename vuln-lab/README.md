# vuln-lab

Deliberately vulnerable Flask web application. Built to test the tools in this repo against known-bad targets.

## Vulnerability Map

| Endpoint | Vulnerability | Tool |
|----------|--------------|------|
| `GET /search?q=` | SQL injection (error-based + blind time) | http-fuzzer |
| `GET /render?template=` | Server-Side Template Injection (Jinja2) | http-fuzzer |
| `GET /fetch?url=` | SSRF (no allowlist) | ssrf-probe |
| `POST /login` | SQL injection in username | http-fuzzer |
| `GET /profile` | JWT accepted with 'none' algorithm | jwt-analyzer |
| `GET /api/user` | Weak JWT secret (`secret`) | jwt-analyzer |

## Setup

```bash
pip install flask pyjwt
python app/app.py
# Runs on http://localhost:5000
```

## Usage Examples

```bash
# SQL injection in search
python ../http-fuzzer/fuzzer.py \
  --url "http://localhost:5000/search?q=hello" \
  --param q

# SSRF in fetch endpoint
python ../ssrf-probe/probe.py \
  --url "http://localhost:5000/fetch?url=http://example.com" \
  --param url --metadata --bypasses

# JWT analysis
TOKEN=$(curl -s -X POST http://localhost:5000/login \
  -d "username=admin&password=admin" | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
python ../jwt-analyzer/analyzer.py "$TOKEN" --forge
```

## Warning

Do not expose this application on a network interface. It is intentionally insecure.
