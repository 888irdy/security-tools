#!/usr/bin/env python3
"""
HTTP parameter fuzzer — finds injection points via response divergence.

Baselines the target, then flags responses that deviate by status,
body length, response time, or error string appearance.
"""

import argparse
import statistics
import sys
import time
import urllib.parse
from pathlib import Path

import requests
from colorama import Fore, Style, init

init(autoreset=True)

ERROR_STRINGS = [
    "syntax error", "sql error", "mysql", "ora-", "pg_query",
    "unclosed quotation", "unterminated string", "sqlite",
    "traceback", "exception", "stack trace", "undefined variable",
    "warning:", "notice:", "jinja2", "templatenotfound",
    "no such file", "permission denied", "os error",
]

DEFAULT_PAYLOADS = [
    # SQLi
    "'", "''", "\"", "1' OR '1'='1", "1 OR 1=1", "' OR 1=1--",
    "1; DROP TABLE users--", "1 UNION SELECT NULL--",
    "1' AND SLEEP(3)--", "1 AND 1=2",
    # SSTI
    "{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{{config}}",
    # Path traversal
    "../", "../../etc/passwd", "%2e%2e/", "..%2f..%2f",
    # XSS
    "<script>alert(1)</script>", "'\"><img src=x onerror=alert(1)>",
    # General probes
    "\x00", "\r\n", "A" * 2048, "%s%s%s%s",
]


def load_wordlist(path: str) -> list[str]:
    try:
        return Path(path).read_text().splitlines()
    except FileNotFoundError:
        print(f"{Fore.RED}[-] Wordlist not found: {path}{Style.RESET_ALL}")
        sys.exit(1)


def inject_param(original_params: dict, param: str, value: str) -> dict:
    params = dict(original_params)
    params[param] = value
    return params


def inject_post_data(data_str: str, param: str, value: str) -> dict:
    pairs = urllib.parse.parse_qsl(data_str, keep_blank_values=True)
    result = {}
    for k, v in pairs:
        result[k] = value if k == param else v
    return result


class Fuzzer:
    def __init__(self, url: str, method: str, param: str,
                 data: str = "", headers: dict = None,
                 timeout: int = 10, baseline_count: int = 5):
        self.url = url
        self.method = method.upper()
        self.param = param
        self.data_str = data
        self.headers = headers or {}
        self.timeout = timeout
        self.baseline_count = baseline_count
        self.session = requests.Session()

        parsed = urllib.parse.urlparse(url)
        self.base_params = dict(urllib.parse.parse_qsl(parsed.query))
        self.base_url = urllib.parse.urlunparse(parsed._replace(query=""))

    def _request(self, value: str):
        params = inject_param(self.base_params, self.param, value) if self.method == "GET" else self.base_params
        data = inject_post_data(self.data_str, self.param, value) if self.method == "POST" else None

        start = time.monotonic()
        resp = self.session.request(
            self.method,
            self.base_url,
            params=params,
            data=data,
            headers=self.headers,
            timeout=self.timeout,
            allow_redirects=False,
        )
        elapsed = time.monotonic() - start
        return resp, elapsed

    def baseline(self, original_value: str):
        print(f"[*] Baselining with {self.baseline_count} requests (param={self.param}, value={repr(original_value)})")
        statuses, lengths, times = [], [], []
        for _ in range(self.baseline_count):
            try:
                resp, elapsed = self._request(original_value)
                statuses.append(resp.status_code)
                lengths.append(len(resp.content))
                times.append(elapsed)
            except requests.RequestException as e:
                print(f"{Fore.RED}[-] Baseline request failed: {e}{Style.RESET_ALL}")
                sys.exit(1)

        base_status = statistics.mode(statuses)
        mean_len = statistics.mean(lengths)
        stdev_len = statistics.stdev(lengths) if len(lengths) > 1 else 0
        mean_time = statistics.mean(times)
        stdev_time = statistics.stdev(times) if len(times) > 1 else 0

        print(f"[*] Baseline: status={base_status} "
              f"body_len={mean_len:.0f}±{stdev_len:.0f} "
              f"time={mean_time*1000:.0f}±{stdev_time*1000:.0f}ms\n")

        return base_status, mean_len, stdev_len, mean_time, stdev_time

    def fuzz(self, payloads: list[str], original_value: str):
        base_status, mean_len, stdev_len, mean_time, stdev_time = self.baseline(original_value)
        findings = []

        for i, payload in enumerate(payloads):
            try:
                resp, elapsed = self._request(payload)
            except requests.Timeout:
                print(f"{Fore.YELLOW}[T] TIMEOUT  payload={repr(payload[:60])}{Style.RESET_ALL}")
                findings.append(("TIMEOUT", payload, None, elapsed))
                continue
            except requests.RequestException:
                continue

            body = resp.text.lower()
            flags = []

            if resp.status_code != base_status:
                flags.append(f"status={resp.status_code}≠{base_status}")

            body_delta = abs(len(resp.content) - mean_len)
            if stdev_len > 0 and body_delta > 2 * stdev_len:
                flags.append(f"body_delta={body_delta:.0f}B")
            elif stdev_len == 0 and body_delta > 50:
                flags.append(f"body_delta={body_delta:.0f}B")

            if elapsed > mean_time + 3 * max(stdev_time, 0.1):
                flags.append(f"slow={elapsed*1000:.0f}ms")

            for err in ERROR_STRINGS:
                if err in body:
                    flags.append(f"error_string={repr(err)}")
                    break

            if flags:
                tag = ", ".join(flags)
                print(f"{Fore.RED}[!] FLAGGED  {tag}  payload={repr(payload[:80])}{Style.RESET_ALL}")
                findings.append(("FLAGGED", payload, resp.status_code, elapsed))
            else:
                if (i + 1) % 20 == 0:
                    print(f"    [{i+1}/{len(payloads)}] ...")

        print(f"\n[*] Done. {len(findings)} finding(s) from {len(payloads)} payloads.")
        return findings


def main():
    p = argparse.ArgumentParser(description="HTTP parameter fuzzer")
    p.add_argument("--url", required=True)
    p.add_argument("--param", required=True, help="Parameter name to fuzz")
    p.add_argument("--method", default="GET", choices=["GET", "POST"])
    p.add_argument("--data", default="", help="POST body (application/x-www-form-urlencoded)")
    p.add_argument("--wordlist", help="Path to payload wordlist (one per line)")
    p.add_argument("--baseline", type=int, default=5, help="Number of baseline requests")
    p.add_argument("--timeout", type=int, default=10)
    p.add_argument("--original-value", default="test", help="Baseline value for the parameter")
    args = p.parse_args()

    payloads = load_wordlist(args.wordlist) if args.wordlist else DEFAULT_PAYLOADS

    fuzzer = Fuzzer(
        url=args.url,
        method=args.method,
        param=args.param,
        data=args.data,
        timeout=args.timeout,
        baseline_count=args.baseline,
    )
    fuzzer.fuzz(payloads, args.original_value)


if __name__ == "__main__":
    main()
