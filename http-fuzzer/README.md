# http-fuzzer

HTTP parameter fuzzer that finds injection points by measuring response divergence.

Unlike wordlist-based fuzzers, this one baseline-profiles the target endpoint first,
then sends payloads and flags responses that deviate significantly from baseline —
by status code, body length delta, response time, or error string appearance.

## Usage

```bash
# Fuzz GET parameters
python fuzzer.py --url "http://localhost:5000/search?q=test" --param q

# Fuzz POST body
python fuzzer.py --url "http://localhost:5000/login" --method POST \
  --data "username=admin&password=test" --param username

# Use a custom wordlist
python fuzzer.py --url "http://target/api?id=1" --param id \
  --wordlist payloads/sqli.txt

# Increase baseline samples for noisy endpoints
python fuzzer.py --url "http://target/search?q=hello" --param q --baseline 10
```

## Detection Logic

1. Send `--baseline` requests with the original value, record (status, body_len, response_time)
2. Compute mean ± 2σ for body length and response time
3. Send each payload, flag if:
   - Status code differs from baseline
   - Body length outside ± 2σ band
   - Response time > baseline mean + 3σ (potential time-based injection)
   - Error strings appear in response body

## Built-in Payload Categories

- `payloads/sqli.txt` — SQL injection probes
- `payloads/ssti.txt` — Server-Side Template Injection probes
- `payloads/path_traversal.txt` — directory traversal sequences
- `payloads/xss.txt` — XSS reflection probes
