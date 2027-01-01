<p align="center">
  <a href="https://ag.tavardt.com/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# HTTP Security Headers & CISA BOD 18-01 & NIST Auditor

[![CI](https://github.com/TAVARDT-USA/security-headers-cisa-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-USA/security-headers-cisa-auditor/actions/workflows/ci.yml)
[![TAVARDT Web Diagnostics](https://img.shields.io/badge/TAVARDT-Web%20Diagnostics-1e00ff.svg)](https://tools.tavardt.com/security-headers-check/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

CISA Binding Operational Directive 18-01 (strict HTTPS/HSTS max-age >= 1 year), NIST SP 800-52, and OWASP HTTP security header baselines

***

## 1. Technical & Regulatory Scope

* **Strict-Transport-Security (HSTS)** (`max-age >= 31536000s`)
* **Content-Security-Policy (CSP)**
* **Clickjacking Defense (X-Frame-Options / frame-ancestors)**
* **X-Content-Type-Options (nosniff)**
* **Referrer-Policy**
* **Permissions-Policy**
* **Server Banner Minimization (Server / X-Powered-By)**

***

## 2. Quick Start (Zero-Dependency CLI)

```bash
python scanner.py https://your-site.com
python scanner.py https://your-site.com --markdown --strict
```

```text
==============================================================
  TAVARDT: HTTP Security & CISA BOD 18-01 & NIST Auditor
==============================================================
  Target: https://your-site.com
  Score:  [####################] 100/100 (Grade A+)
  Status: COMPLIANT (>= 80)
==============================================================
```

***

## 3. GitHub Actions Automation (CI/CD)

```yaml
name: HTTP Security Audit
on: [push, pull_request]

jobs:
  http-security:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-USA/security-headers-cisa-auditor@v1
        with:
          target: https://your-site.com
          strict: "true"
          format: "markdown"
```

***

## 4. Automated Tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Frequently Asked Questions (Legal & Technical FAQ)

### 1. Why does the US scanner require HSTS `max-age >= 31536000`?

CISA BOD 18-01 mandates HTTPS enforcement with HSTS `max-age` of at least 1 year (31536000 seconds) across federal web assets and is widely adopted as the US enterprise baseline.

### 2. Why does exposing `Server` or `X-Powered-By` versions lose points?

Detailed version banners accelerate automated CVE fingerprinting; minimizing server banners aligns with NIST and CIS hardening benchmarks.

### 3. Does `CSP frame-ancestors` satisfy clickjacking protection?

Yes. Either `X-Frame-Options` or `frame-ancestors` inside `Content-Security-Policy` passes the clickjacking control.

### 4. How does `Referrer-Policy` protect US multi-state privacy compliance?

Setting `strict-origin-when-cross-origin` or stricter prevents session tokens, email hashes, and query parameters from leaking to third-party domains.

### 5. How can teams fail CI/CD builds on missing security headers?

Enable `strict: "true"` in the GitHub Action or pass `--strict` to `scanner.py` to exit with code 1 whenever the score drops below 80.

***

## Useful Links

* **Free Web Analyzer:** https://tools.tavardt.com/security-headers-check/
* **Corporate Portal:** https://your-site.com
* **Technical Contact:** https://ag.tavardt.com/contact/

***

## License

Distributed under the MIT License. See [LICENSE](LICENSE).

© 2027 TAVARDT. All rights reserved.
