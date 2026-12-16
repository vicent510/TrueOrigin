# TrueOrigin

**Origin IP discovery and CDN/proxy analysis for authorized security testing.**

TrueOrigin finds the real server (the *origin*) behind CDNs, reverse proxies
and WAFs such as Cloudflare, Akamai, Fastly, CloudFront, Imperva or Sucuri.
It also checks each finding: a candidate is reported as **confirmed** only
when it serves the site's own content for the site's Host/SNI and passes a
negative control.

- **No dependencies:** pure Python standard library (3.8+), including its own DNS client.
- **Evidence-based:** every conclusion comes with the evidence for and against it.
- **Careful about false positives:** CDN edge IPs are recognised and discarded, wildcard DNS
  is filtered out, and generic server software (nginx, Let's Encrypt certificates...)
  is not mistaken for a CDN.

> ⚠️ **Authorized use only.** Use TrueOrigin only on systems you own or have
> explicit written permission to test. See [Legal](#legal).

---

## Contents

- [Installation](#installation)
- [Quick start](#quick-start)
- [Options](#options)
- [How it works](#how-it-works)
- [Reading the results](#reading-the-results)
- [Output formats](#output-formats)
- [Examples](#examples)
- [Limitations](#limitations)
- [Development](#development)
- [Legal](#legal)

## Installation

```bash
git clone https://github.com/vicent510/TrueOrigin.git
cd TrueOrigin
python3 trueorigin.py --version
```

Or install it as a command:

```bash
pip install .
trueorigin --version
```

Requirements: Python 3.8 or newer. No third-party packages.

## Quick start

```bash
trueorigin example.com                 # standard analysis
trueorigin example.com --ct            # + Certificate Transparency subdomains
trueorigin example.com -e -v           # extended ports, full detail
trueorigin example.com -o report.md    # also save a Markdown report
trueorigin example.com --json > r.json # machine-readable output
```

The target can be a domain, an IP or a URL (`https://example.com/path` → `example.com`).

## Options

| Option | Description |
|---|---|
| `-e, --extended` | Extended port list (~70 ports, including cPanel and Cloudflare alternate ports) |
| `-p, --ports LIST` | Custom ports, e.g. `80,443,8000-8100` |
| `-t, --timeout SEC` | Network timeout (default 5) |
| `--threads N` | Max concurrent workers (default 50) |
| `--ct` | Query Certificate Transparency logs (crt.sh) for subdomains |
| `-w, --wordlist FILE` | Extra subdomain labels, one per line (added to the ~130 built in) |
| `--resolver IPS` | DNS server(s) to query, comma-separated (default: system resolver) |
| `--no-rdap` | Skip RDAP lookups (ASN via DNS is still used) |
| `--skip-inference`, `--no-validate` | Skip the Host/SNI origin validation step |
| `--max-candidates N` | Max candidates to validate (default 25) |
| `--json` | Print the full report as JSON on stdout |
| `-o, --output FILE` | Also write the report to a file: `.json`, `.md` or anything else for plain text |
| `-v, --verbose` | Show every candidate, signal and evidence item, plus debug logs |
| `-q, --quiet` | No progress messages |
| `--no-color` | Disable colors (also off automatically when not on a TTY, or when `NO_COLOR` is set) |
| `--version` | Show the version |

Progress messages go to **stderr** and the report to **stdout**, so
`trueorigin x --json > file.json` gives you clean JSON.

## How it works

```
 validate ──► port scan ──► proxy/CDN fingerprint ──┐
     │                                              ├─► correlate ─► enrich ─► validate ─► score ─► report
     └──────► DNS intelligence (in parallel) ───────┘
```

1. **Target validation:** normalizes the input, resolves every A record and checks reachability (ICMP, then parallel TCP probes).
2. **Port scan:** a TCP connect scan with banner grabbing.
3. **Proxy/CDN fingerprinting** of each open port, using the real `Host` and SNI:
   - weighted header signatures for 15 providers (`cf-ray`, `x-amz-cf-id`, `x-iinfo`...)
   - provider cookies (`__cf_bm`, `incap_ses_`, `ak_bmsc`...)
   - certificate markers specific to a CDN, and certificates shared by many sites
   - **offline CDN IP ranges** (Cloudflare, Fastly, Imperva, Sucuri)
   - IP leaks in response headers (`X-Backend-Server`, `X-Real-IP`, `Via`...)
   - error responses (403/503 from the WAF) are fingerprinted too
4. **DNS intelligence,** using a built-in DNS client:
   - the CNAME chain (detects `*.cloudfront.net`, `*.edgekey.net`, ...), NS and DNS provider
   - **MX** records (third-party mail providers are ignored) and **SPF** `ip4:`/`a:` mechanisms
   - **wildcard detection,** so `*.domain` does not produce hundreds of false candidates
   - parallel enumeration of ~130 subdomains that often bypass the CDN, plus your own wordlist
   - optional **Certificate Transparency** subdomains (`--ct`)
5. **Correlation:** decides whether the resolved IP is an *edge*, the *origin*, or *mixed* (for
   example a CDN-looking web front on an IP that also exposes SSH or MySQL, which a real CDN
   edge never does). It also turns header leaks and IP SANs into candidates.
6. **Enrichment:** the CDN range check, the ASN from Team Cymru over DNS, and RDAP (organization,
   network, country). CDN edges are flagged and left out of validation.
7. **Origin validation:** each candidate gets a request for the site with the real
   `Host` header and SNI. The response is compared with the public one (status, title, redirect
   target, and text similarity with noise removed). A **negative control** with a random Host shows
   whether the server really routes by virtual host. The certificate is also checked for the domain.
8. **Scoring:** a log-odds model that combines the evidence for and against each candidate.
   See [docs/SCORING.md](docs/SCORING.md).

More detail is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Reading the results

Each candidate comes with a **verdict**, a **score** and the evidence behind it:

| Verdict | Meaning |
|---|---|
| **Confirmed origin** | Serves the site's content when asked directly, and answers differently to an unknown Host |
| **Origin (content match)** | Serves the same content, but the server answers the same for any Host (single-site server, mirror or default site) |
| **Likely origin** | Strong indicators (header leak, explicit `origin.` subdomain...) but no content match. Capped at 85% |
| **Possible origin** | Some indicators; verify manually |
| **Unlikely** | Weak or contradicting evidence |
| **CDN edge (not origin)** | The IP belongs to a CDN/WAF network. Hidden unless you use `-v` |

Confidence levels: **HIGH** ≥ 75%, **MEDIUM** ≥ 45%, **LOW** below that.

In the console, evidence is marked **`+`** (supports the origin hypothesis),
**`-`** (contradicts it) or **`.`** (informational).

The **Assessment** line describes the resolved IP itself:

- `edge`: the domain is behind a CDN/WAF, so the origin is hidden.
- `origin`: no CDN/WAF was detected, so the server is directly exposed.
- `mixed`: the web ports look like a CDN, but non-web services are open on the same IP.

## Output formats

- **Console:** sections for target, ports and TLS, DNS, candidates, evidence, recommendations and a summary.
- **JSON** (`--json` or `-o file.json`): the complete report, with each port's detection
  signals, the full DNS data, the validation results for every candidate, the score
  breakdown, and every evidence item with its type and polarity.
- **Markdown** (`-o file.md`): a shareable report with tables.
- **Text** (`-o file.txt`): the console report without colors, in verbose mode.

The JSON schema is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#json-report).

## Examples

**Domain behind Cloudflare, origin found by a forgotten subdomain:**

```
Origin IP Candidates
  #1 203.0.113.10  95% HIGH  - Confirmed origin
     Network:  AS24940 | HETZNER-AS | DE
     Found by: subdomain dev.shop.example
     Check:    HTTPS/443 CONFIRMED status=200 sim=97% title='Shop Example'
     + [confirmed] 203.0.113.10 serves shop.example directly over HTTPS/443 - content match confirmed
     + [strong] subdomain dev.shop.example resolves to non-CDN IP 203.0.113.10
```

**Domain not behind any CDN:**

```
  Assessment: No CDN/WAF detected; the resolved IP appears to be the origin
```

## Limitations

- A correctly configured origin (a firewall that only allows the CDN's ranges, authenticated
  origin pulls, Cloudflare Tunnel...) cannot be found with these techniques. That is the intended outcome.
- Discovery depends on misconfigurations: DNS records, mail, header leaks, certificates.
- The CDN IP ranges are built in. Providers change them occasionally; the ASN/RDAP checks
  act as a second line of detection.
- Shared hosting can produce content matches on IPs that host many sites. The negative
  control and the warnings point these cases out.
- Only IPv4 candidates are validated.
- `--ct` and RDAP send the domain or candidate IPs to public services (crt.sh, rdap.org).
  Leave them off (`--no-rdap`, no `--ct`) if that is a concern.

## Development

```bash
python3 -m unittest discover -s tests -t .
```

The tests need no network access: they start local HTTP servers to exercise
proxy detection and origin validation for real.

Project layout:

```
trueorigin.py            CLI and pipeline orchestration
trueorigin_core/
  validator.py           target normalization, resolution, reachability
  scanner.py             TCP connect scanner + banners
  fingerprint.py         raw HTTP(S) client with Host/SNI control, TLS/X.509 decoding
  proxy_detector.py      CDN/WAF signatures (headers, cookies, certs, IP ranges)
  dnsclient.py           minimal RFC 1035 DNS client (A/AAAA/CNAME/NS/MX/TXT)
  dns_analysis.py        DNS intelligence, wildcard filter, subdomains, CT
  correlator.py          edge vs origin assessment, leak correlation
  inference.py           origin validation (content similarity + negative control)
  scoring.py             log-odds evidence model
  output.py              console / JSON / Markdown rendering
  utils.py               evidence model, CDN ranges, ASN/RDAP enrichment
tests/                   unit and local integration tests
docs/                    architecture and scoring documentation
```

See [CHANGELOG.md](CHANGELOG.md) for the release history.

## Legal

**Authorized use only.** This tool is intended for:

- security audits of systems you own
- penetration tests with written authorization
- education and research

Port scanning and probing systems without permission may be illegal in your
country. The authors accept no liability for misuse.

## License

MIT. See [LICENSE](LICENSE).
