---
name: osv-check
description: Verify CVE/GHSA advisories and package supply-chain status (OSV vulnerabilities + npm deprecation / PyPI yank metadata).
---

# osv-check

Cloudflare Worker API for verifying vulnerability advisories and package supply-chain health against `api.osv.dev`, `registry.npmjs.org`, and `pypi.org`.

## Endpoints

### `GET /`
Returns an HTML documentation page by default, or JSON service metadata when `Accept: application/json` is sent.

### `GET /health`
Returns service health and upstream data sources:
```json
{
  "ok": true,
  "service": "osv-check",
  "sources": ["api.osv.dev", "registry.npmjs.org", "pypi.org"]
}
```

### `GET /verify/cve?id=<CVE-or-GHSA-ID>`
Validates `CVE-YYYY-NNNN+` or `GHSA-xxxx-xxxx-xxxx` format and queries `https://api.osv.dev/v1/vulns/<id>`.

```bash
curl "https://<worker-url>/verify/cve?id=CVE-2021-44228"
```

Response (`200`):
```json
{
  "ok": true,
  "id": "CVE-2021-44228",
  "summary": "...",
  "severity": [],
  "affected": [],
  "references": [],
  "source_url": "https://osv.dev/vulnerability/CVE-2021-44228"
}
```

Errors: `400` invalid/missing ID, `404` advisory not found, `502` upstream error.

### `POST /verify/package`
Checks package vulnerabilities via `https://api.osv.dev/v1/query` and, for `npm` and `PyPI`, inspects registry metadata (`deprecated`, `yanked`, `latest_version`).

Supported ecosystems: `npm`, `PyPI`, `Go`, `crates.io`.

```bash
curl -X POST "https://<worker-url>/verify/package" \
  -H "Content-Type: application/json" \
  -d '{"ecosystem":"npm","name":"lodash","version":"4.17.20"}'
```

Response (`200`):
```json
{
  "ok": true,
  "ecosystem": "npm",
  "name": "lodash",
  "version": "4.17.20",
  "verdict": "VULNERABLE",
  "vuln_count": 1,
  "vulns": [...],
  "registry_meta": {
    "source": "registry.npmjs.org",
    "found": true,
    "latest_version": "4.17.21",
    "deprecated": false,
    "deprecation_reason": null,
    "yanked": false,
    "yank_reason": null
  }
}
```

`verdict` values:
- `VULNERABLE` — OSV returned 1 or more advisories
- `DEPRECATED_OR_YANKED` — no OSV advisories, but npm `deprecated` or PyPI `yanked` is true
- `CLEAN` — no OSV advisories and not deprecated/yanked

## Local Testing

```bash
node --test /workspace/osv-check/worker.test.mjs
```
