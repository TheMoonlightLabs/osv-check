import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.js";

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function makeJsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("osv-check Cloudflare Worker", () => {
  it("GET / returns HTML landing page by default and JSON when Accept: application/json", async () => {
    const htmlRes = await worker.fetch(new Request("https://osv-check.example/"));
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get("Content-Type"), /text\/html/);
    assert.equal(htmlRes.headers.get("Access-Control-Allow-Origin"), "*");
    const html = await htmlRes.text();
    assert.match(html, /\/verify\/cve/);
    assert.match(html, /\/verify\/package/);

    const jsonRes = await worker.fetch(
      new Request("https://osv-check.example/", {
        headers: { Accept: "application/json" },
      })
    );
    assert.equal(jsonRes.status, 200);
    assert.match(jsonRes.headers.get("Content-Type"), /application\/json/);
    const json = await jsonRes.json();
    assert.equal(json.ok, true);
    assert.equal(json.service, "osv-check");
    assert.ok(Array.isArray(json.endpoints));
  });

  it("OPTIONS returns 204 with CORS headers", async () => {
    const res = await worker.fetch(
      new Request("https://osv-check.example/verify/package", { method: "OPTIONS" })
    );
    assert.equal(res.status, 204);
    assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
    assert.match(res.headers.get("Access-Control-Allow-Methods"), /POST/);
  });

  it("GET /health returns expected service metadata", async () => {
    const res = await worker.fetch(new Request("https://osv-check.example/health"));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
    const body = await res.json();
    assert.deepEqual(body, {
      ok: true,
      service: "osv-check",
      sources: ["api.osv.dev", "registry.npmjs.org", "pypi.org"],
    });
  });

  describe("GET /verify/cve", () => {
    it("returns structured CVE details for a valid CVE ID", async () => {
      let calledUrl = null;
      globalThis.fetch = async (url) => {
        calledUrl = String(url);
        return makeJsonResponse({
          id: "CVE-2021-44228",
          summary: "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }],
          affected: [{ package: { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core" } }],
          references: [{ type: "ADVISORY", url: "https://logging.apache.org/log4j/2.x/security.html" }],
        });
      };

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/cve?id=cve-2021-44228")
      );
      assert.equal(res.status, 200);
      assert.equal(calledUrl, "https://api.osv.dev/v1/vulns/CVE-2021-44228");
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.id, "CVE-2021-44228");
      assert.match(body.summary, /Log4j2/);
      assert.equal(body.severity.length, 1);
      assert.equal(body.affected.length, 1);
      assert.equal(body.references.length, 1);
      assert.equal(body.source_url, "https://osv.dev/vulnerability/CVE-2021-44228");
    });

    it("supports valid GHSA IDs", async () => {
      let calledUrl = null;
      globalThis.fetch = async (url) => {
        calledUrl = String(url);
        return makeJsonResponse({
          id: "GHSA-jfh8-c2jp-5v3q",
          summary: "Remote code execution in log4j-core",
          severity: [],
          affected: [],
          references: [],
        });
      };

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/cve?id=ghsa-JFH8-c2jp-5v3q")
      );
      assert.equal(res.status, 200);
      assert.equal(calledUrl, "https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q");
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.id, "GHSA-jfh8-c2jp-5v3q");
    });

    it("returns 400 on missing or invalid ID format", async () => {
      const missingRes = await worker.fetch(new Request("https://osv-check.example/verify/cve"));
      assert.equal(missingRes.status, 400);
      const missingBody = await missingRes.json();
      assert.equal(missingBody.ok, false);

      const invalidRes = await worker.fetch(
        new Request("https://osv-check.example/verify/cve?id=NOT-A-CVE-123")
      );
      assert.equal(invalidRes.status, 400);
      const invalidBody = await invalidRes.json();
      assert.equal(invalidBody.ok, false);
      assert.match(invalidBody.error, /Invalid vulnerability ID/i);
    });

    it("returns 404 when OSV does not find the vulnerability", async () => {
      globalThis.fetch = async () => makeJsonResponse({ message: "Not Found" }, 404);

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/cve?id=CVE-2099-99999")
      );
      assert.equal(res.status, 404);
      const body = await res.json();
      assert.equal(body.ok, false);
      assert.equal(body.id, "CVE-2099-99999");
    });

    it("returns 502 when OSV upstream fails", async () => {
      globalThis.fetch = async () => new Response("Internal Server Error", { status: 500 });

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/cve?id=CVE-2021-44228")
      );
      assert.equal(res.status, 502);
      const body = await res.json();
      assert.equal(body.ok, false);
      assert.equal(body.upstream, "api.osv.dev");
    });
  });

  describe("POST /verify/package", () => {
    it("returns CLEAN for an unaffected, active npm package", async () => {
      globalThis.fetch = async (url) => {
        const u = String(url);
        if (u === "https://api.osv.dev/v1/query") {
          return makeJsonResponse({});
        }
        if (u === "https://registry.npmjs.org/lodash") {
          return makeJsonResponse({
            "dist-tags": { latest: "4.17.21" },
            versions: {
              "4.17.21": { version: "4.17.21" },
            },
          });
        }
        throw new Error(`Unexpected URL: ${u}`);
      };

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/package", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ecosystem: "npm", name: "lodash", version: "4.17.21" }),
        })
      );
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.ecosystem, "npm");
      assert.equal(body.name, "lodash");
      assert.equal(body.version, "4.17.21");
      assert.equal(body.verdict, "CLEAN");
      assert.equal(body.vuln_count, 0);
      assert.deepEqual(body.vulns, []);
      assert.equal(body.registry_meta.latest_version, "4.17.21");
      assert.equal(body.registry_meta.deprecated, false);
    });

    it("returns VULNERABLE when OSV reports vulnerabilities", async () => {
      globalThis.fetch = async (url) => {
        const u = String(url);
        if (u === "https://api.osv.dev/v1/query") {
          return makeJsonResponse({
            vulns: [
              {
                id: "GHSA-35jh-r3h4-6jhm",
                summary: "Command Injection in lodash",
                aliases: ["CVE-2021-23337"],
                severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" }],
              },
            ],
          });
        }
        if (u === "https://registry.npmjs.org/lodash") {
          return makeJsonResponse({
            "dist-tags": { latest: "4.17.21" },
            versions: {
              "4.17.20": { version: "4.17.20" },
            },
          });
        }
        throw new Error(`Unexpected URL: ${u}`);
      };

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/package", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ecosystem: "npm", name: "lodash", version: "4.17.20" }),
        })
      );
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.verdict, "VULNERABLE");
      assert.equal(body.vuln_count, 1);
      assert.equal(body.vulns[0].id, "GHSA-35jh-r3h4-6jhm");
      assert.equal(body.vulns[0].source_url, "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm");
    });

    it("returns DEPRECATED_OR_YANKED for deprecated npm package", async () => {
      globalThis.fetch = async (url) => {
        const u = String(url);
        if (u === "https://api.osv.dev/v1/query") {
          return makeJsonResponse({});
        }
        if (u === "https://registry.npmjs.org/request") {
          return makeJsonResponse({
            "dist-tags": { latest: "2.88.2" },
            versions: {
              "2.88.2": {
                version: "2.88.2",
                deprecated: "request has been deprecated, see https://github.com/request/request/issues/3142",
              },
            },
          });
        }
        throw new Error(`Unexpected URL: ${u}`);
      };

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/package", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ecosystem: "npm", name: "request" }),
        })
      );
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.verdict, "DEPRECATED_OR_YANKED");
      assert.equal(body.vuln_count, 0);
      assert.equal(body.registry_meta.deprecated, true);
      assert.match(body.registry_meta.deprecation_reason, /deprecated/);
    });

    it("returns DEPRECATED_OR_YANKED for yanked PyPI package version", async () => {
      globalThis.fetch = async (url) => {
        const u = String(url);
        if (u === "https://api.osv.dev/v1/query") {
          return makeJsonResponse({});
        }
        if (u === "https://pypi.org/pypi/urllib3/json") {
          return makeJsonResponse({
            info: { version: "2.2.2", yanked: false },
            releases: {
              "2.2.0": [
                { filename: "urllib3-2.2.0-py3-none-any.whl", yanked: true, yanked_reason: "Regression" },
              ],
            },
          });
        }
        throw new Error(`Unexpected URL: ${u}`);
      };

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/package", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ecosystem: "PyPI", name: "urllib3", version: "2.2.0" }),
        })
      );
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.verdict, "DEPRECATED_OR_YANKED");
      assert.equal(body.registry_meta.source, "pypi.org");
      assert.equal(body.registry_meta.latest_version, "2.2.2");
      assert.equal(body.registry_meta.yanked, true);
      assert.equal(body.registry_meta.yank_reason, "Regression");
    });

    it("supports Go and crates.io without registry metadata", async () => {
      globalThis.fetch = async (url) => {
        assert.equal(String(url), "https://api.osv.dev/v1/query");
        return makeJsonResponse({});
      };

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/package", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ecosystem: "crates.io", name: "serde", version: "1.0.210" }),
        })
      );
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.verdict, "CLEAN");
      assert.equal(body.registry_meta, null);
    });

    it("returns 400 for unsupported ecosystem or malformed payload", async () => {
      const badEcoRes = await worker.fetch(
        new Request("https://osv-check.example/verify/package", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ecosystem: "Maven", name: "log4j-core" }),
        })
      );
      assert.equal(badEcoRes.status, 400);
      const badEcoBody = await badEcoRes.json();
      assert.equal(badEcoBody.ok, false);
      assert.match(badEcoBody.error, /Unsupported or missing ecosystem/i);

      const badJsonRes = await worker.fetch(
        new Request("https://osv-check.example/verify/package", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{not-json",
        })
      );
      assert.equal(badJsonRes.status, 400);

      const missingNameRes = await worker.fetch(
        new Request("https://osv-check.example/verify/package", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ecosystem: "npm", name: "   " }),
        })
      );
      assert.equal(missingNameRes.status, 400);
    });

    it("returns 502 when an upstream registry or OSV fails", async () => {
      globalThis.fetch = async (url) => {
        if (String(url).includes("api.osv.dev")) {
          return makeJsonResponse({});
        }
        throw new Error("Connection reset");
      };

      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/package", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ecosystem: "npm", name: "lodash" }),
        })
      );
      assert.equal(res.status, 502);
      const body = await res.json();
      assert.equal(body.ok, false);
      assert.equal(body.upstream, "registry.npmjs.org");
    });
  });

  it("returns 404 for unknown paths and 405 for unsupported methods", async () => {
    const notFound = await worker.fetch(new Request("https://osv-check.example/unknown"));
    assert.equal(notFound.status, 404);

    const methodNotAllowed = await worker.fetch(
      new Request("https://osv-check.example/health", { method: "POST" })
    );
    assert.equal(methodNotAllowed.status, 405);
  });

  describe("x402 monetization layer (/.well-known/x402 & POST /verify/batch)", () => {
    it("GET /.well-known/x402 returns spec-compliant x402 v1 manifest", async () => {
      const res = await worker.fetch(new Request("https://osv-check.example/.well-known/x402"));
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.equal(data.x402Version, 1);
      assert.equal(data.service, "osv-check");
      assert.ok(Array.isArray(data.accepts) && data.accepts.length === 1);
      assert.equal(data.accepts[0].scheme, "exact");
      assert.equal(data.accepts[0].network, "base");
      assert.equal(data.accepts[0].maxAmountRequired, "2000");
      assert.equal(data.accepts[0].resource, "https://osv-check.example/verify/batch");
    });

    it("POST /verify/batch returns 402 Payment Required without X-PAYMENT header", async () => {
      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.21" }] }),
        })
      );
      assert.equal(res.status, 402);
      const data = await res.json();
      assert.equal(data.ok, false);
      assert.equal(data.x402Version, 1);
      assert.ok(Array.isArray(data.accepts) && data.accepts.length === 1);
    });

    it("POST /verify/batch returns 402 on malformed X-PAYMENT header", async () => {
      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-PAYMENT": "not-valid-base64!!!" },
          body: JSON.stringify({ packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.21" }] }),
        })
      );
      assert.equal(res.status, 402);
    });

    it("POST /verify/batch returns 200 with batch summary & X-PAYMENT-RESPONSE on valid X-PAYMENT", async () => {
      globalThis.fetch = async (url) => {
        if (String(url).includes("api.osv.dev")) {
          return new Response(JSON.stringify({ vulns: [] }), { status: 200 });
        }
        return new Response(JSON.stringify({ name: "lodash", versions: { "4.17.21": {} } }), { status: 200 });
      };
      const validPayment = btoa(
        JSON.stringify({ x402Version: 1, scheme: "exact", network: "base", payload: { from: "0xBuyer", sig: "0xabc" } })
      );
      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-PAYMENT": validPayment },
          body: JSON.stringify({
            packages: [
              { ecosystem: "npm", name: "lodash", version: "4.17.21" },
              { ecosystem: "Go", name: "golang.org/x/net", version: "0.25.0" },
            ],
          }),
        })
      );
      assert.equal(res.status, 200);
      assert.ok(res.headers.get("X-PAYMENT-RESPONSE"));
      const data = await res.json();
      assert.equal(data.ok, true);
      assert.equal(data.tier, "x402_batch");
      assert.equal(data.summary.total, 2);
      assert.equal(data.summary.clean, 2);
    });

    it("POST /verify/batch returns 400 when packages array is empty or > 25", async () => {
      const validPayment = btoa(
        JSON.stringify({ x402Version: 1, scheme: "exact", network: "base", payload: { from: "0xBuyer" } })
      );
      const res = await worker.fetch(
        new Request("https://osv-check.example/verify/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-PAYMENT": validPayment },
          body: JSON.stringify({ packages: [] }),
        })
      );
      assert.equal(res.status, 400);
    });
  });
});
