# Changelog

## 2.0.0

A large rework of detection, evaluation and reporting.

### Fixed
- **TLS analysis never worked:** with `CERT_NONE`, `getpeercert()` returns an empty dict, so
  the issuer, subject, SANs and IP SANs were never read. Certificates are now decoded from DER.
- **Error responses lost their headers:** a 403/503 from a WAF (for example a Cloudflare block
  page) dropped its headers, so the CDN went undetected.
- **False "proxied" results:** a `Server: nginx` header, or any certificate from DigiCert, Sectigo,
  Google Trust Services or Let's Encrypt, forced a port to be marked as proxied. Origins
  running nginx were thrown away.
- **Evidence matched IPs by substring** (`1.2.3.4` matched `1.2.3.45`) and was appended
  more than once, which inflated scores.
- **Evidence against a candidate increased its score** ("port 443 is behind Cloudflare"
  counted as positive).
- **Wildcard DNS** produced a false candidate for every subdomain checked.
- The TLS retry in origin validation reused a socket left broken by the failed handshake.
- DNS enumeration ran twice; origin validation was skipped whenever any port looked direct.
- `ECONNREFUSED` was hard-coded to Linux's value (111); ping timeout units were wrong on macOS
  and a sub-second timeout became `-W 0`.
- `socket.setdefaulttimeout()` changed the timeout for the whole process.
- `__pycache__` files were committed.

### Added
- Built-in **DNS client** (no dependencies): CNAME chain, NS and DNS provider, **MX**, **SPF**
  (`ip4:`, `a:`), AAAA.
- **Wildcard DNS detection** and filtering.
- About 130 built-in subdomain labels (up from 34), `--wordlist`, parallel resolution.
- **Certificate Transparency** discovery through crt.sh (`--ct`).
- **CNAME-based CDN detection** (CloudFront, Akamai, Fastly, Azure, Imperva, Sucuri...).
- **Offline CDN IP ranges** (Cloudflare, Fastly, Imperva, Sucuri) and **ASN lookup** through Team Cymru DNS.
- Weighted signatures for 15 CDN/WAF/PaaS providers, provider **cookies**, CDN-specific
  certificate markers, and detection of shared edge certificates.
- **Target assessment:** `edge` / `origin` / `mixed` (for example SSH or a database exposed next to a CDN-looking web front).
- **Origin validation 2.0:** raw HTTP client with explicit Host/SNI, chunked and gzip decoding,
  content **similarity** that ignores page noise, certificate-covers-domain check, and a
  **random-Host negative control** that proves virtual-host routing.
- **Scoring 2.0:** a log-odds model with evidence **polarity**, per-category caps, hard rules
  for CDN edges and validated origins, verdicts, and lists of evidence for and against.
- Richer console report: per-port provider, status, server and title; TLS summary; DNS section;
  per-candidate ASN, organization and country, discovery sources, validation checks and
  evidence for and against; tailored recommendations; run summary.
- Output formats: `--json` (full structured report), `-o report.md|.json|.txt`.
- CLI: `-p/--ports` with ranges, `--threads`, `--resolver`, `--no-rdap`, `--max-candidates`,
  `-q/--quiet`, `--version`; URLs accepted as the target; color is off automatically when not on a TTY or when `NO_COLOR` is set.
- Parallel reachability probes, proxy detection, enrichment and validation; DNS runs alongside the scan.
- Unit and local integration test suite (`python3 -m unittest`), GitHub Actions CI, `pyproject.toml`
  with a `trueorigin` console command.
- Documentation: `docs/ARCHITECTURE.md`, `docs/SCORING.md`.

### Changed
- Progress messages go to stderr and the report to stdout.
- The log level defaults to WARNING (DEBUG with `-v`).
- `--skip-inference` now has the alias `--no-validate`.

## 1.0.0

- First release.
