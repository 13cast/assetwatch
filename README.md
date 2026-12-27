# AssetWatch

CLI tool in Go for passive subdomain discovery, HTTP security header auditing, and TLS certificate monitoring.

![AssetWatch CLI output](docs/preview.png)

## Features

- Passive subdomain enumeration via [crt.sh](https://crt.sh) Certificate Transparency logs (with retries and HackerTarget fallback)
- Concurrent HTTP/HTTPS probing with configurable worker pool and timeouts
- Security header checks (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`)
- TLS certificate validation and days-to-expiry reporting
- Basic technology fingerprinting from response headers, cookies, and HTML meta tags
- Baseline comparison (`--baseline` / `diff`) to detect new/removed hosts and security regressions
- Terminal table, JSON, and CSV output

## Installation

Requires Go 1.22+.

```bash
go install github.com/13cast/assetwatch@latest
```

Or build from source:

```bash
git clone https://github.com/13cast/assetwatch.git
cd assetwatch
go build -o assetwatch .
```

## Usage

```bash
assetwatch audit -d example.com
```

With custom concurrency and report export:

```bash
assetwatch audit -d example.com \
  --workers 20 \
  --timeout 10s \
  --json report.json \
  --csv report.csv \
  --verbose
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-d, --domain` | *(required)* | Root domain to audit |
| `--workers` | `10` | Number of parallel HTTP workers |
| `--timeout` | `8s` | Per-host HTTP request timeout |
| `--json` | | Save JSON report to this path |
| `--csv` | | Save CSV report to this path |
| `--baseline` | | Previous JSON report to compare against |
| `--fail-on-change` | `false` | Exit with code 1 if any changes are detected |
| `--fail-on-regression` | `false` | Exit with code 1 if security/availability regressions are detected |
| `--alive` | `false` | Only include reachable hosts in the output |
| `-v, --verbose` | `false` | Print progress logs to stderr |

### Compare two saved reports

```bash
assetwatch diff old_report.json new_report.json --fail-on-regression
```

## Example output

```text
AUDIT REPORT: example.com (4 hosts discovered, 3 active)

HOST                 STATUS        HSTS   CSP   XFO   TLS DAYS   TECH STACK
----                 ------        ----   ---   ---   --------   ----------
example.com          200           ✓      ✓     ✓     312d       Nginx
www.example.com      200           ✓      ✗     ✓     312d       Nginx
mail.example.com     301           ✗      ✗     ✗     98d        Apache
legacy.example.com   UNREACHABLE   -      -     -     -          -
```

## Project layout

```text
assetwatch/
├── cmd/               # Cobra CLI commands and flags
├── internal/
│   └── orchestrator/  # Pipeline controller
├── pkg/
│   ├── dns_enum/      # Passive subdomain discovery via crt.sh
│   ├── http_inspector/# HTTP/HTTPS probing, security headers, TLS checks
│   ├── tech_detector/ # Header, cookie, and HTML fingerprinting
│   ├── reporter/      # Table, JSON, and CSV output
│   └── diff/          # Baseline comparison and regression detection
├── main.go
└── go.mod
```

## Note

Subdomain discovery is passive (crt.sh), while HTTP inspection sends direct requests to discovered hosts. Only scan domains you are authorized to test.

## License

MIT
