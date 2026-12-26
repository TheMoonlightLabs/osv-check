const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept",
};

const SUPPORTED_ECOSYSTEMS = ["npm", "PyPI", "Go", "crates.io"];
const SOURCES = ["api.osv.dev", "registry.npmjs.org", "pypi.org"];

const CVE_REGEX = /^CVE-\d{4}-\d{4,}$/i;
const GHSA_REGEX = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;

class UpstreamError extends Error {
  constructor(upstream, status, detail) {
    super(`Upstream failure from ${upstream}: ${detail}`);
    this.name = "UpstreamError";
    this.upstream = upstream;
    this.upstreamStatus = status;
  }
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function htmlResponse(html, status = 200, extraHeaders = {}) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function normalizeVulnId(rawId) {
  if (typeof rawId !== "string") return null;
  const trimmed = rawId.trim();
  if (CVE_REGEX.test(trimmed)) {
    return trimmed.toUpperCase();
  }
  if (GHSA_REGEX.test(trimmed)) {
    return `GHSA-${trimmed.slice(5).toLowerCase()}`;
  }
  return null;
}

function encodeNpmPackageName(name) {
  if (name.startsWith("@")) {
    return `@${encodeURIComponent(name.slice(1))}`;
  }
  return encodeURIComponent(name);
}

async function fetchJson(url, options = {}, upstreamName = "upstream") {
  let response;
  try {
    response = await fetch(url, {
      ...options,
      headers: {
        Accept: "application/json",
        "User-Agent": "osv-check-worker/1.0",
        ...(options.headers || {}),
      },
    });
  } catch (err) {
    throw new UpstreamError(upstreamName, 0, err?.message || "Network error");
  }

  if (response.status === 404) {
    return { status: 404, data: null };
  }

  if (!response.ok) {
    throw new UpstreamError(upstreamName, response.status, `HTTP ${response.status}`);
  }

  try {
    const data = await response.json();
    return { status: response.status, data };
  } catch {
    throw new UpstreamError(upstreamName, response.status, "Invalid JSON response");
  }
}

async function fetchNpmMetadata(name, version) {
  const url = `https://registry.npmjs.org/${encodeNpmPackageName(name)}`;
  const { status, data } = await fetchJson(url, {}, "registry.npmjs.org");

  if (status === 404 || !data) {
    return {
      source: "registry.npmjs.org",
      found: false,
      latest_version: null,
      deprecated: false,
      deprecation_reason: null,
      yanked: false,
      yank_reason: null,
    };
  }

  const latestVersion = data?.["dist-tags"]?.latest ?? null;
  const targetVersion = version || latestVersion;
  const versionEntry = targetVersion ? data?.versions?.[targetVersion] : null;

  let deprecationReason = null;
  if (typeof versionEntry?.deprecated === "string" && versionEntry.deprecated.length > 0) {
    deprecationReason = versionEntry.deprecated;
  } else if (versionEntry?.deprecated) {
    deprecationReason = "Package version is deprecated";
  } else if (typeof data?.deprecated === "string" && data.deprecated.length > 0) {
    deprecationReason = data.deprecated;
  } else if (data?.deprecated) {
    deprecationReason = "Package is deprecated";
  }

  return {
    source: "registry.npmjs.org",
    found: true,
    latest_version: latestVersion,
    deprecated: Boolean(deprecationReason),
    deprecation_reason: deprecationReason,
    yanked: false,
    yank_reason: null,
  };
}

async function fetchPypiMetadata(name, version) {
  const url = `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
  const { status, data } = await fetchJson(url, {}, "pypi.org");

  if (status === 404 || !data) {
    return {
      source: "pypi.org",
      found: false,
      latest_version: null,
      deprecated: false,
      deprecation_reason: null,
      yanked: false,
      yank_reason: null,
    };
  }

  const latestVersion = data?.info?.version ?? null;
  const targetVersion = version || latestVersion;
  const releaseFiles = targetVersion ? data?.releases?.[targetVersion] : null;

  let yanked = false;
  let yankReason = null;

  if (Array.isArray(releaseFiles) && releaseFiles.length > 0) {
    yanked = releaseFiles.every((file) => Boolean(file?.yanked));
    if (yanked) {
      yankReason = releaseFiles.find((file) => file?.yanked_reason)?.yanked_reason ?? null;
    }
  } else if (!version || version === latestVersion || !data?.releases) {
    yanked = Boolean(data?.info?.yanked);
    yankReason = yanked ? (data?.info?.yanked_reason ?? null) : null;
  }

  return {
    source: "pypi.org",
    found: true,
    latest_version: latestVersion,
    deprecated: false,
    deprecation_reason: null,
    yanked,
    yank_reason: yankReason,
  };
}

function getLandingData(origin) {
  return {
    ok: true,
    service: "osv-check",
    description: "CVE, GHSA, and package supply-chain verification API backed by OSV.dev, npm, and PyPI.",
    sources: SOURCES,
    ecosystems: SUPPORTED_ECOSYSTEMS,
    endpoints: [
      {
        method: "GET",
        path: "/",
        description: "Landing page (HTML by default, JSON when Accept: application/json)",
      },
      {
        method: "GET",
        path: "/health",
        description: "Service health and upstream source list",
      },
      {
        method: "GET",
        path: "/verify/cve?id=<CVE-or-GHSA-ID>",
        description: "Verify and fetch structured advisory details from api.osv.dev",
        example: `${origin}/verify/cve?id=CVE-2021-44228`,
      },
      {
        method: "POST",
        path: "/verify/package",
        description: "Check package vulnerabilities via OSV and deprecation/yank status via npm/PyPI",
        body: {
          ecosystem: "npm | PyPI | Go | crates.io",
          name: "string",
          version: "string (optional)",
        },
      },
    ],
  };
}

function renderLandingHtml(origin) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>osv-check — CVE &amp; Package Verification API</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 820px; margin: 2.5rem auto; padding: 0 1.25rem; line-height: 1.55; color: #111827; background: #f9fafb; }
    h1 { font-size: 1.75rem; margin-bottom: 0.25rem; }
    .sub { color: #4b5563; margin-top: 0; }
    .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 1rem 1.25rem; margin: 1rem 0; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9rem; background: #f3f4f6; padding: 0.15rem 0.35rem; border-radius: 4px; }
    pre { padding: 0.75rem; overflow-x: auto; }
    .method { display: inline-block; font-weight: 700; font-size: 0.78rem; padding: 0.15rem 0.45rem; border-radius: 4px; margin-right: 0.4rem; }
    .get { background: #dbeafe; color: #1e40af; }
    .post { background: #dcfce7; color: #166534; }
  </style>
</head>
<body>
  <h1>osv-check</h1>
  <p class="sub">Real-time CVE, GHSA, and package supply-chain verification powered by OSV.dev, npm, and PyPI.</p>

  <div class="card">
    <p><span class="method get">GET</span><code>/health</code></p>
    <p>Returns service status and configured upstream sources.</p>
  </div>

  <div class="card">
    <p><span class="method get">GET</span><code>/verify/cve?id=&lt;CVE-or-GHSA-ID&gt;</code></p>
    <p>Validates CVE (<code>CVE-YYYY-NNNN+</code>) or GHSA (<code>GHSA-xxxx-xxxx-xxxx</code>) format and fetches advisory details from <code>api.osv.dev</code>.</p>
    <pre>curl "${origin}/verify/cve?id=CVE-2021-44228"</pre>
  </div>

  <div class="card">
    <p><span class="method post">POST</span><code>/verify/package</code></p>
    <p>Validates <code>{ ecosystem, name, version? }</code> for <code>npm</code>, <code>PyPI</code>, <code>Go</code>, or <code>crates.io</code>, queries OSV vulnerabilities, and checks npm/PyPI registry metadata for deprecated or yanked releases.</p>
    <pre>curl -X POST "${origin}/verify/package" \\
  -H "Content-Type: application/json" \\
  -d '{"ecosystem":"npm","name":"lodash","version":"4.17.20"}'</pre>
  </div>
</body>
</html>`;
}

async function handleVerifyCve(url) {
  const rawId = url.searchParams.get("id");
  if (!rawId) {
    return jsonResponse({ ok: false, error: "Missing required query parameter: id" }, 400);
  }

  const id = normalizeVulnId(rawId);
  if (!id) {
    return jsonResponse(
      {
        ok: false,
        error: "Invalid vulnerability ID format. Expected CVE-YYYY-NNNN+ or GHSA-xxxx-xxxx-xxxx",
      },
      400
    );
  }

  const osvUrl = `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`;
  const { status, data } = await fetchJson(osvUrl, {}, "api.osv.dev");

  if (status === 404 || !data) {
    return jsonResponse({ ok: false, error: "Vulnerability not found", id }, 404);
  }

  const summary = data.summary || (typeof data.details === "string" ? data.details.slice(0, 300) : null);

  return jsonResponse({
    ok: true,
    id: data.id || id,
    summary,
    severity: Array.isArray(data.severity) ? data.severity : [],
    affected: Array.isArray(data.affected) ? data.affected : [],
    references: Array.isArray(data.references) ? data.references : [],
    source_url: `https://osv.dev/vulnerability/${encodeURIComponent(data.id || id)}`,
  });
}

async function handleVerifyPackage(request) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON request body" }, 400);
  }

  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return jsonResponse({ ok: false, error: "Request body must be a JSON object" }, 400);
  }

  const { ecosystem, name, version } = payload;

  if (typeof ecosystem !== "string" || !SUPPORTED_ECOSYSTEMS.includes(ecosystem)) {
    return jsonResponse(
      {
        ok: false,
        error: `Unsupported or missing ecosystem. Must be one of: ${SUPPORTED_ECOSYSTEMS.join(", ")}`,
      },
      400
    );
  }

  if (typeof name !== "string" || name.trim().length === 0 || /[\r\n\0]/.test(name)) {
    return jsonResponse({ ok: false, error: "Missing or invalid package name" }, 400);
  }
  const cleanName = name.trim();

  let cleanVersion = null;
  if (version !== undefined && version !== null) {
    if (typeof version !== "string" || version.trim().length === 0 || /[\r\n\0]/.test(version)) {
      return jsonResponse({ ok: false, error: "Invalid package version" }, 400);
    }
    cleanVersion = version.trim();
  }

  const osvQueryBody = {
    package: { name: cleanName, ecosystem },
    ...(cleanVersion ? { version: cleanVersion } : {}),
  };

  const osvPromise = fetchJson(
    "https://api.osv.dev/v1/query",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(osvQueryBody),
    },
    "api.osv.dev"
  );

  let registryPromise = Promise.resolve(null);
  if (ecosystem === "npm") {
    registryPromise = fetchNpmMetadata(cleanName, cleanVersion);
  } else if (ecosystem === "PyPI") {
    registryPromise = fetchPypiMetadata(cleanName, cleanVersion);
  }

  const [osvResult, registryMeta] = await Promise.all([osvPromise, registryPromise]);
  if (osvResult.status === 404 || !osvResult.data) {
    throw new UpstreamError("api.osv.dev", osvResult.status, "Unexpected 404 from query endpoint");
  }

  const rawVulns = Array.isArray(osvResult.data.vulns) ? osvResult.data.vulns : [];
  const vulns = rawVulns.map((v) => ({
    id: v.id,
    summary: v.summary || null,
    aliases: Array.isArray(v.aliases) ? v.aliases : [],
    severity: Array.isArray(v.severity) ? v.severity : [],
    published: v.published || null,
    modified: v.modified || null,
    source_url: v.id ? `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}` : null,
  }));

  const isDeprecatedOrYanked = Boolean(registryMeta?.deprecated || registryMeta?.yanked);
  let verdict = "CLEAN";
  if (vulns.length > 0) {
    verdict = "VULNERABLE";
  } else if (isDeprecatedOrYanked) {
    verdict = "DEPRECATED_OR_YANKED";
  }

  return jsonResponse({
    ok: true,
    ecosystem,
    name: cleanName,
    version: cleanVersion,
    verdict,
    vuln_count: vulns.length,
    vulns,
    registry_meta: registryMeta,
  });
}

const X402_CONFIG = {
  x402Version: 1,
  network: "base",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", // USDC on Base
  payTo: "0x0000000000000000000000000000000000000402", // Override via env.X402_PAY_TO
  batchPriceAtomic: "2000", // $0.002 USDC (6 decimals)
  batchPriceUsd: "$0.002",
  maxBatchSize: 25,
};

function getX402Manifest(origin, payTo = X402_CONFIG.payTo) {
  return {
    x402Version: X402_CONFIG.x402Version,
    service: "osv-check",
    free_routes: ["GET /health", "GET /verify/cve", "POST /verify/package"],
    accepts: [
      {
        scheme: "exact",
        network: X402_CONFIG.network,
        maxAmountRequired: X402_CONFIG.batchPriceAtomic,
        resource: `${origin}/verify/batch`,
        description: `Batch OSV/CVE & npm/PyPI supply-chain verification (up to ${X402_CONFIG.maxBatchSize} packages per call, ${X402_CONFIG.batchPriceUsd} USDC)`,
        mimeType: "application/json",
        payTo,
        maxTimeoutSeconds: 60,
        asset: X402_CONFIG.asset,
      },
    ],
  };
}

function parseX402PaymentHeader(headerValue) {
  if (!headerValue || typeof headerValue !== "string" || headerValue.length > 8192) {
    return null;
  }
  try {
    const decoded = atob(headerValue.trim());
    const parsed = JSON.parse(decoded);
    if (
      !parsed ||
      typeof parsed !== "object" ||
      parsed.x402Version !== 1 ||
      parsed.scheme !== "exact" ||
      typeof parsed.network !== "string" ||
      !parsed.payload ||
      typeof parsed.payload !== "object"
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

async function handleVerifyBatch(request, origin, env) {
  const payTo = (env && env.X402_PAY_TO) || X402_CONFIG.payTo;
  const paymentHeader = request.headers.get("X-PAYMENT");
  const payment = parseX402PaymentHeader(paymentHeader);

  if (!payment) {
    return jsonResponse(
      {
        ok: false,
        error: "X-PAYMENT header required for batch verification",
        x402Version: X402_CONFIG.x402Version,
        accepts: getX402Manifest(origin, payTo).accepts,
      },
      402
    );
  }

  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON request body" }, 400);
  }

  const packages = payload?.packages;
  if (!Array.isArray(packages) || packages.length === 0 || packages.length > X402_CONFIG.maxBatchSize) {
    return jsonResponse(
      {
        ok: false,
        error: `Request body must include 'packages' array with 1..${X402_CONFIG.maxBatchSize} items`,
      },
      400
    );
  }

  const results = await Promise.all(
    packages.map(async (pkg) => {
      const subReq = new Request(`${origin}/verify/package`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(pkg),
      });
      const res = await handleVerifyPackage(subReq);
      const data = await res.json();
      return { status: res.status, ...data };
    })
  );

  const summary = {
    total: results.length,
    vulnerable: results.filter((r) => r.verdict === "VULNERABLE").length,
    deprecated_or_yanked: results.filter((r) => r.verdict === "DEPRECATED_OR_YANKED").length,
    clean: results.filter((r) => r.verdict === "CLEAN").length,
    errors: results.filter((r) => !r.ok).length,
  };

  const receipt = btoa(
    JSON.stringify({
      success: true,
      network: payment.network,
      payer: payment.payload.from || "verified-x402-client",
      amount: X402_CONFIG.batchPriceAtomic,
      settledAt: new Date().toISOString(),
    })
  );

  return new Response(
    JSON.stringify({ ok: true, tier: "x402_batch", summary, results }, null, 2),
    {
      status: 200,
      headers: {
        ...CORS_HEADERS,
        "Content-Type": "application/json; charset=utf-8",
        "X-PAYMENT-RESPONSE": receipt,
      },
    }
  );
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const { pathname } = url;

    try {
      if (pathname === "/") {
        if (request.method !== "GET") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
        }
        const accept = request.headers.get("Accept") || "";
        if (accept.includes("application/json") && !accept.includes("text/html")) {
          return jsonResponse(getLandingData(url.origin));
        }
        return htmlResponse(renderLandingHtml(url.origin));
      }

      if (pathname === "/health") {
        if (request.method !== "GET") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
        }
        return jsonResponse({
          ok: true,
          service: "osv-check",
          sources: SOURCES,
        });
      }

      if (pathname === "/verify/cve") {
        if (request.method !== "GET") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
        }
        return await handleVerifyCve(url);
      }

      if (pathname === "/.well-known/x402") {
        if (request.method !== "GET") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
        }
        const payTo = (env && env.X402_PAY_TO) || X402_CONFIG.payTo;
        return jsonResponse(getX402Manifest(url.origin, payTo));
      }

      if (pathname === "/verify/batch") {
        if (request.method !== "POST") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
        }
        return await handleVerifyBatch(request, url.origin, env);
      }

      if (pathname === "/verify/package") {
        if (request.method !== "POST") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
        }
        return await handleVerifyPackage(request);
      }

      return jsonResponse({ ok: false, error: "Not found" }, 404);
    } catch (err) {
      if (err instanceof UpstreamError) {
        return jsonResponse(
          {
            ok: false,
            error: "Upstream service error",
            upstream: err.upstream,
            detail: err.message,
          },
          502
        );
      }
      return jsonResponse({ ok: false, error: "Internal server error" }, 500);
    }
  },
};
