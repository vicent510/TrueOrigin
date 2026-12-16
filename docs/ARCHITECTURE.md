# Architecture

This document explains how TrueOrigin turns a target into a ranked, evidence-backed
list of origin candidates.

## Pipeline

```
                    ┌──────────────────────────────┐
 target ─► Validator├─► PortScanner ─► ProxyDetector├─► Correlator ─┐
                    │                               │               │
                    └─► DNSAnalyzer (background) ───┘               │
                                                                    ▼
              report ◄─ Formatter ◄─ Scorer ◄─ InferenceEngine ◄─ Enrichment
```

| Phase | Module | Output |
|---|---|---|
| 1. Validation | `validator.py` | normalized target, all A records, reachability |
| 2. Port scan | `scanner.py` | open ports, banners |
| 3. Fingerprinting | `proxy_detector.py`, `fingerprint.py` | per-port provider, confidence, signals, HTTP/TLS details, header leaks |
| 4. DNS intelligence | `dns_analysis.py`, `dnsclient.py` | CNAME/NS/MX/SPF/wildcard/subdomains and candidate IPs with their sources |
| 5. Correlation | `correlator.py` | verdict on the resolved IP (`edge`/`origin`/`mixed`), leak candidates |
| 6. Enrichment | `utils.enrich_candidate` | CDN range, ASN (Team Cymru DNS), RDAP owner, edge flag |
| 7. Validation | `inference.py` | per-candidate, per-port match level, similarity, vhost routing |
| 8. Scoring | `scoring.py` | final score, verdict, evidence for and against, warnings |
| 9. Rendering | `output.py` | console, JSON, Markdown |

Phase 4 runs in a background thread while phases 2–3 run. DNS enumeration,
port fingerprinting, enrichment and validation are all parallelized with
thread pools sized by `--threads`.

## The evidence model

Every observation is an `Evidence` object (`utils.py`):

| Field | Meaning |
|---|---|
| `source` | Which technique produced it (also used to pick its scoring category) |
| `finding` | A sentence a person can read |
| `evidence_type` | `confirmed` (directly observed), `strong`, `moderate` or `weak` |
| `polarity` | `+1` supports "this IP is the origin", `-1` contradicts it, `0` informational |
| `raw_data` | Structured details, serialized into the JSON report |

Polarity is the key design choice in v2: in v1 a finding such as "port 443 is
behind Cloudflare" *raised* the score of the IP it was attached to. Now it
lowers the score.

Evidence is linked to candidates in two ways: modules attach it directly, and
afterwards global evidence that names the candidate IP *exactly* (`text_mentions_ip`,
so that `1.2.3.4` does not match `1.2.3.45`) is merged in, without duplicates.

## Detection details

### CDN/WAF fingerprinting (`proxy_detector.py`)

- **Header signatures** carry weights: `1.0` means the header is unique to the
  provider (`cf-ray`, `x-amz-cf-id`); lower weights are for ambiguous ones (`x-timer`).
- **Cookies** set by the provider's bot management add `0.8`.
- **Certificate markers** count only when they are specific to a CDN (for example
  `Cloudflare Inc ECC CA`). Public CAs such as DigiCert, Sectigo or Let's Encrypt are
  *not* treated as signals. A certificate with more than 40 SANs is reported as a
  shared edge certificate.
- **IP ranges:** if the IP falls inside a published CDN range, that adds `1.0`.
- **Generic proxy software** (nginx, HAProxy, Varnish, Envoy...) and generic headers
  (`Via`, `X-Cache`, `Age`) add at most 0.6 × 0.15 to the score. They never decide the result
  alone, because origins run the same software.
- A port counts as proxied when the provider confidence is at least 0.6 or the combined
  confidence is at least 0.5.

### DNS intelligence (`dns_analysis.py`)

- The built-in client (`dnsclient.py`) speaks RFC 1035 over UDP, falls back to TCP when the
  answer is truncated, caches answers and uses the system's `resolv.conf` (or `--resolver`,
  or the `TRUEORIGIN_RESOLVER` environment variable). If raw DNS is blocked on the network,
  it falls back to `getaddrinfo` and skips the MX/TXT/NS analysis.
- **Wildcard filter:** two random labels are resolved; subdomains that resolve only to
  wildcard IPs are discarded.
- **Candidate filter:** private or reserved IPs, the domain's own IPs, CDN-range IPs and
  subdomains whose CNAME points at a CDN are never candidates. They are still recorded
  as evidence.
- **SPF:** single hosts (`/30` or smaller, and `a:` mechanisms) become candidates; larger
  networks are reported but not expanded.
- **MX:** hosts at known third-party mail providers (Google, Microsoft 365, Proofpoint...)
  are ignored. A null MX is recognized.

### Origin validation (`inference.py`)

For every non-edge candidate and port (443/HTTPS and 80/HTTP):

1. Fetch the **baseline**: the public site, through the CDN.
2. Fetch the site **from the candidate IP**, with `Host: domain` and `SNI: domain`.
3. Compare the two:
   - status code, `<title>`, redirect target
   - **content similarity:** HTML is reduced to visible text, with scripts, styles, long numbers,
     hex tokens and nonces removed; the score is the average of token-set Jaccard and
     `difflib` sequence ratio
   - whether the certificate covers the domain
4. Classify the result:
   - `confirmed`: status matches and (similarity ≥ 0.9 on a page of real size, or title matches and similarity ≥ 0.7)
   - `strong`: status matches and (title, redirect or similarity ≥ 0.6)
   - `weak`: partial similarity, or the certificate covers the domain
5. **Negative control:** request the same IP with a random `Host`. If the answer differs,
   the server routes by virtual host, which proves the match is specific to the domain.
   If the answer is the same, a `strong` match is downgraded, because it is a generic page.

## JSON report

Top-level keys of `--json` / `-o file.json`:

| Key | Content |
|---|---|
| `meta` | tool, version, timestamp, duration, target, resolved IPs, options |
| `assessment` | `target_verdict`, inconsistencies, `confirmed_origins`, recommendations |
| `open_ports[]` | port, service, banner, proxied, provider, `detection` (signals, HTTP and TLS details) |
| `dns` | forward IPs, IPv6, CNAME chain, NS, DNS provider, MX, SPF, wildcard, subdomains, `candidate_sources` |
| `origin_validation` | `baseline` per scheme/port; `results` per IP (level, similarity, status, title, vhost routing, notes) |
| `origin_candidates[]` | score, level, verdict, validated, edge flag, ASN/org/country, sources, score breakdown, evidence for and against, warnings |
| `evidence[]` | every evidence item, with type and polarity |

## Extending

- **New CDN:** add header signatures to `ProxyDetector.PROVIDER_HEADERS`, cookies to
  `PROVIDER_COOKIES`, CNAME patterns to `DNSAnalyzer.CDN_HOST_PATTERNS`, ASN keywords to
  `utils._CDN_KEYWORDS` and, if published, IP ranges to `utils.CDN_IP_RANGES`.
- **New discovery source:** produce candidate IPs plus `Evidence` items with the right
  polarity, and add the evidence `source` to `ConfidenceScorer.SOURCE_CATEGORIES`.
