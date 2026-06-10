# security-tools

Original security tooling built for personal research and lab use.

## Tools

| Tool | Description | Language |
|------|-------------|----------|
| [http-fuzzer](./http-fuzzer/) | HTTP parameter fuzzer — finds injection points via response divergence | Python |
| [ssrf-probe](./ssrf-probe/) | SSRF detection and exploitation assistant for lab environments | Python |
| [jwt-analyzer](./jwt-analyzer/) | JWT security analyzer — algorithm confusion, weak secrets, claim auditing | Python |
| [vuln-lab](./vuln-lab/) | Purpose-built vulnerable web app for testing the tools above | Python/Flask |

## Philosophy

These tools are written to do one thing well. No frameworks, minimal dependencies. The source is short enough to read in one sitting — that's intentional.

## Setup

```bash
pip install -r requirements.txt
```

## vuln-lab

`vuln-lab` is a deliberately vulnerable Flask app that contains the vulnerability classes each tool targets. It exists so I can test the tools against a known-bad target and verify detection accuracy.

See [vuln-lab/README.md](./vuln-lab/README.md) for the vulnerability map.

## Disclaimer

For authorized testing and lab use only.
