# Scoring model

TrueOrigin turns the evidence about each candidate into a probability-like
score. The model is in `trueorigin_core/scoring.py`.

## 1. Prior

Each candidate starts from a prior that depends on **how it was found**:

| Source | Prior |
|---|---|
| Subdomain named `origin`, `direct`, `backend`, `bypass`, `real`... | 0.50 |
| `dev`, `staging`, `old`, `cpanel`, `ftp`... | 0.42 |
| Other subdomains | 0.38 |
| MX / SPF / mail subdomains | 0.35 |
| Header leak or certificate IP SAN | 0.55 |
| Resolved IP with no CDN in front | 0.50–0.60 |

Each additional independent source adds +0.04 (up to 0.60).

## 2. Evidence weights (log-odds)

Each piece of evidence adds `weight × category multiplier × polarity` to the
log-odds of the prior:

| Type | Weight |
|---|---|
| confirmed | 2.5 |
| strong | 1.5 |
| moderate | 0.7 |
| weak | 0.25 |

| Category | Multiplier | Cap (±) |
|---|---|---|
| origin_validation | 1.3 | 4.5 |
| header_leak | 1.0 | 2.5 |
| certificate | 1.0 | 2.0 |
| correlation | 0.9 | 2.0 |
| dns_discovery | 0.7 | 1.2 |
| infrastructure | 0.6 | 3.0 |
| behavioral | 0.4 | 0.8 |

The sum is clipped separately for each category (**cap**), so 30 subdomains
pointing at the same IP cannot add up to certainty: repeated evidence of the
same kind gives diminishing returns. Neutral evidence (polarity 0) is listed
but has no effect.

`score = sigmoid(logit(prior) + Σ clipped category sums)`

## 3. Hard rules

After that calculation:

| Condition | Effect |
|---|---|
| IP is a CDN/WAF edge (range or ASN) | score ≤ 0.15, verdict *CDN edge* |
| Content match confirmed **and** vhost routing proven | score ≥ 0.95, verdict *Confirmed origin* |
| Content match confirmed | score ≥ 0.85, verdict *Origin (content match)* |
| No content match | score ≤ 0.85 (at most *Likely origin*) |

The last rule makes sure that circumstantial evidence alone never outranks
a direct observation.

## 4. Levels and verdicts

| Score | Level |
|---|---|
| ≥ 0.75 | HIGH |
| ≥ 0.45 | MEDIUM |
| < 0.45 | LOW |

## Worked example

`dev.shop.example → 203.0.113.10` (prior 0.42, logit −0.32):

| Evidence | Category | Contribution |
|---|---|---|
| DNS Discovery (strong, +) | dns_discovery | +1.05 |
| IP Intelligence: non-CDN (moderate, +) | infrastructure | +0.42 |
| Origin Validation HTTPS (confirmed, +) | origin_validation | +3.25 |
| Origin Validation HTTP (confirmed, +) | origin_validation | +3.25 → capped at 4.5 |

Total log-odds ≈ −0.32 + 1.05 + 0.42 + 4.5 = 5.65, which gives a score of about 0.996.
Because the negative control proved vhost routing, the verdict is **Confirmed origin**.

Each candidate's per-category contributions appear in the JSON report as
`score_breakdown`.
