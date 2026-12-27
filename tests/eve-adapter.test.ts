import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  createRing0EveProvider,
  getSandbox,
  Ring0EveSandbox,
  translateEveNetworkPolicy,
} from "../src/index.js";

const VALID_KEY = "ring0_eve_test_key";

interface MockRequest {
  method: string;
  url: string;
  body: Record<string, any>;
}

interface MockApi {
  server: http.Server;
  baseUrl: string;
  requests: MockRequest[];
  sandboxes: Map<string, Record<string, any>>;
}

function startMockApi(): Promise<MockApi> {
  const sandboxes = new Map<string, Record<string, any>>();
  const requests: MockRequest[] = [];
  let seq = 1;

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const bodyText = Buffer.concat(chunks).toString("utf8");
      const body = bodyText ? (JSON.parse(bodyText) as Record<string, any>) : {};
      const method = req.method ?? "GET";
      const reqUrl = req.url ?? "/";
      requests.push({ method, url: reqUrl, body });

      const send = (status: number, data: unknown) => {
        const str = JSON.stringify(data);
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(str);
      };

      if (req.headers.authorization !== `Bearer ${VALID_KEY}`) {
        send(401, { error: "unauthorized", message: "missing token" });
        return;
      }

      const pathname = new URL(reqUrl, "http://127.0.0.1").pathname;

      if (method === "POST" && pathname === "/api/v1/sandboxes") {
        const id = `sbx-eve-${seq++}`;
        const sbx = {
          id,
          name: body.name ?? id,
          size: body.size ?? "default",
          region: body.region ?? "us-east",
          state: "running",
          nested_kvm: Boolean(body.nested_kvm),
          generation: 1,
          node_id: "node-us-east-1",
          guest_ip: "198.51.100.20",
          ssh_command: `ring0 ssh ${id}`,
          preview_base_url: `https://on.ring0.run/s/${id}`,
          idle_hibernate_secs: body.idle_hibernate_secs ?? 0,
          hard_ttl_secs: body.hard_ttl_secs ?? 86400,
          last_state_change_unix: 1700000000,
          created_at: "2026-01-01T00:00:00Z",
          network_policy: body.network_policy,
        };
        sandboxes.set(id, sbx);
        send(201, sbx);
        return;
      }

      if (method === "GET" && pathname === "/api/v1/sandboxes") {
        send(200, Array.from(sandboxes.values()));
        return;
      }

      const match = pathname.match(/^\/api\/v1\/sandboxes\/([^/]+)(?:\/(.*))?$/);
      if (match) {
        const [, id, rest = ""] = match;
        const sbx = sandboxes.get(id);
        if (!sbx) {
          send(404, { error: "not_found", message: `sandbox ${id} not found` });
          return;
        }

        if (method === "GET" && rest === "") {
          send(200, sbx);
          return;
        }
        if (method === "POST" && rest === "commands") {
          send(200, {
            exit_code: 0,
            stdout: `eve-ran: ${body.cmd}\n`,
            stderr: "",
            duration_ms: 8,
            truncated: false,
          });
          return;
        }
        if (method === "PUT" && rest === "files") {
          send(200, { path: body.path, bytes_written: String(body.content ?? "").length });
          return;
        }
        if (method === "POST" && rest === "hibernate") {
          sbx.state = "hibernated";
          send(200, {
            sandbox: sbx,
            snapshot_id: `snap-${id}`,
            snapshot_ms: 400,
            local_nvme_mib: 220,
            r2_zstd_mib: 0,
          });
          return;
        }
        if (method === "POST" && rest === "wake") {
          sbx.state = "running";
          sbx.generation += 1;
          send(200, { sandbox: sbx, wake_ms: 344, generation: sbx.generation });
          return;
        }
        if (method === "POST" && rest === "fork") {
          const childId = `sbx-eve-${seq++}`;
          const child = {
            ...sbx,
            id: childId,
            name: body.name ?? `${sbx.name}-fork`,
            generation: sbx.generation + 1,
            preview_base_url: `https://on.ring0.run/s/${childId}`,
          };
          sandboxes.set(childId, child);
          send(201, child);
          return;
        }
        if (method === "PUT" && rest === "network-policy") {
          sbx.network_policy = body;
          send(200, { applied: true });
          return;
        }
        if (method === "DELETE" && rest === "") {
          sandboxes.delete(id);
          res.writeHead(204);
          res.end();
          return;
        }
      }

      send(404, { error: "not_found", message: `unhandled ${method} ${pathname}` });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}`, requests, sandboxes });
    });
  });
}

describe("@ring0/eve-adapter", () => {
  let mock: MockApi;

  before(async () => {
    mock = await startMockApi();
  });

  after(async () => {
    await new Promise<void>((resolve) => mock.server.close(() => resolve()));
  });

  it("translates Eve transformHeaders + forwardURL + attachOIDCToken into Safe YOLO network_policy", () => {
    const translated = translateEveNetworkPolicy({
      outbound: "allow",
      allowDomains: ["registry.npmjs.org"],
      transformHeaders: {
        "api.anthropic.com": {
          headers: {
            "x-api-key": {
              secretRef: "org_sec_anthropic",
              placeholder: "RING0_ANTHROPIC_DUMMY",
            },
          },
          methods: ["POST"],
          pathPrefix: "/v1/",
        },
        "internal-api.acme.com": {
          headers: { Authorization: "Bearer org_sec_internal" },
          forwardURL: "https://gateway.acme.com/sandbox-egress",
          attachOIDCToken: true,
        },
      },
      budgets: [
        {
          id: "llm-cap",
          domain: "api.anthropic.com",
          maxRequests: 100,
          windowSecs: 3600,
        },
      ],
      approvals: [
        {
          id: "stripe-gate",
          domain: "api.stripe.com",
          methods: ["POST"],
          pathPrefix: "/v1/charges",
          webhookUrl: "https://hooks.acme.com/approve",
          timeoutSecs: 180,
        },
      ],
    })!;

    assert.equal(translated.outbound, "allow");
    assert.equal(translated.inbound, "ring0-only");
    assert.deepEqual(translated.allow_domains, [
      "registry.npmjs.org",
      "api.anthropic.com",
      "internal-api.acme.com",
    ]);

    assert.equal(translated.credentials?.length, 2);
    assert.deepEqual(translated.credentials?.[0], {
      domain: "api.anthropic.com",
      methods: ["POST"],
      path_prefix: "/v1/",
      header_name: "x-api-key",
      placeholder: "RING0_ANTHROPIC_DUMMY",
      secret_ref: "org_sec_anthropic",
      forward_url: "",
      attach_oidc_token: false,
    });
    assert.deepEqual(translated.credentials?.[1], {
      domain: "internal-api.acme.com",
      methods: [],
      path_prefix: "",
      header_name: "Authorization",
      placeholder: "RING0_EVE_PLACEHOLDER_INTERNAL_API_ACME_COM_AUTHORIZATION",
      secret_ref: "Bearer org_sec_internal",
      forward_url: "https://gateway.acme.com/sandbox-egress",
      attach_oidc_token: true,
    });

    assert.equal(translated.budgets?.[0]?.max_requests, 100);
    assert.equal(translated.budgets?.[0]?.window_secs, 3600);
    assert.equal(translated.approvals?.[0]?.path_prefix, "/v1/charges");
    assert.equal(translated.approvals?.[0]?.timeout_secs, 180);
  });

  it("translates Vercel Sandbox allow-map + shorthand modes cleanly", () => {
    assert.equal(translateEveNetworkPolicy("allow-all")?.outbound, "open");
    assert.equal(translateEveNetworkPolicy("deny-all")?.outbound, "deny");

    const fromAllowMap = translateEveNetworkPolicy({
      allow: {
        "api.github.com": [
          {
            transform: [{ headers: { Authorization: "Bearer gh_secret_ref" } }],
            forwardURL: "https://egress.acme.com",
            attachOIDCToken: true,
          },
        ],
      },
    })!;
    assert.equal(fromAllowMap.outbound, "allow");
    assert.deepEqual(fromAllowMap.allow_domains, ["api.github.com"]);
    assert.equal(fromAllowMap.credentials?.[0]?.header_name, "Authorization");
    assert.equal(fromAllowMap.credentials?.[0]?.forward_url, "https://egress.acme.com");
    assert.equal(fromAllowMap.credentials?.[0]?.attach_oidc_token, true);
  });

  it("supports durable Eve sandbox lifecycle: getSandbox, runCommand, hibernate, Wake-on-HTTP previewUrl, reuse wake, and fork", async () => {
    const provider = createRing0EveProvider({
      apiUrl: mock.baseUrl,
      edgeUrl: "https://on.ring0.run",
      apiKey: VALID_KEY,
    });

    const sbx = await provider.getSandbox({
      name: "eve-thread-42",
      size: "small",
      networkPolicy: {
        transformHeaders: [
          {
            domain: "api.openai.com",
            headerName: "Authorization",
            secretRef: "org_sec_openai",
            forwardURL: "https://proxy.acme.com",
            attachOIDCToken: true,
          },
        ],
      },
    });
    assert.ok(sbx instanceof Ring0EveSandbox);
    assert.equal(sbx.previewUrl(3000), `https://on.ring0.run/s/${sbx.id}/3000`);
    assert.equal(sbx.domain(3000), `https://on.ring0.run/s/${sbx.id}/3000`);

    const createReq = mock.requests.find((r) => r.method === "POST" && r.url === "/api/v1/sandboxes")!;
    assert.equal(createReq.body.network_policy.credentials[0].forward_url, "https://proxy.acme.com");
    assert.equal(createReq.body.network_policy.credentials[0].attach_oidc_token, true);

    const res = await sbx.runCommand("git", ["status", "--short"]);
    assert.equal(res.exitCode, 0);
    assert.equal(res.output(), "eve-ran: git 'status' '--short'\n");

    const written = await sbx.writeFiles([{ path: "/workspace/memory.md", content: "# Durable\n" }]);
    assert.equal(written[0]?.bytes_written, 10);

    const hib = await sbx.hibernate();
    assert.equal(hib.sandbox.state, "hibernated");
    assert.equal(sbx.state, "hibernated");

    const resumed = await provider.getSandbox({
      name: "eve-thread-42",
      reuseByName: true,
    });
    assert.equal(resumed.id, sbx.id);
    assert.equal(resumed.state, "running");

    const forked = await resumed.fork({
      name: "eve-thread-42-branch",
      networkPolicy: "deny-all",
    });
    assert.notEqual(forked.id, resumed.id);
    const forkReq = mock.requests.find((r) => r.url === `/api/v1/sandboxes/${sbx.id}/fork`)!;
    assert.equal(forkReq.body.mode, "live_ram_and_disk");
    assert.equal(forkReq.body.network_policy.outbound, "deny");

    const attached = await getSandbox({
      apiUrl: mock.baseUrl,
      edgeUrl: "https://on.ring0.run",
      apiKey: VALID_KEY,
      sandboxId: forked.id,
    });
    assert.equal(attached.id, forked.id);

    await attached.destroy();
    await resumed.destroy();
  });

  it("preserves forwardURL and attachOIDCToken on header-less transforms and empty headers, and fails closed in strict mode", () => {
    // 1. Entry-level forwardURL + attachOIDCToken inside header-less transform entry
    const entryForward = translateEveNetworkPolicy({
      allow: {
        "internal.acme.com": [
          {
            transform: [
              {
                forwardURL: "https://gateway.acme.com/egress",
                attachOIDCToken: true,
                methods: ["POST"],
                pathPrefix: "/v1/",
              },
            ],
          },
        ],
      },
    })!;
    assert.equal(entryForward.outbound, "allow");
    assert.deepEqual(entryForward.allow_domains, ["internal.acme.com"]);
    assert.equal(entryForward.credentials?.length, 1);
    assert.deepEqual(entryForward.credentials?.[0], {
      domain: "internal.acme.com",
      methods: ["POST"],
      path_prefix: "/v1/",
      header_name: "x-ring0-forward",
      placeholder: "",
      secret_ref: "",
      forward_url: "https://gateway.acme.com/egress",
      attach_oidc_token: true,
    });

    // 2. Rule-level forwardURL with empty headers object on transform entry
    const ruleForwardEmptyHeaders = translateEveNetworkPolicy({
      allow: {
        "payments.acme.com": [
          {
            forwardURL: "https://gateway.acme.com/pay",
            attachOIDCToken: true,
            transform: [{ headers: {} }],
          },
        ],
      },
    })!;
    assert.equal(ruleForwardEmptyHeaders.credentials?.length, 1);
    assert.equal(ruleForwardEmptyHeaders.credentials?.[0]?.forward_url, "https://gateway.acme.com/pay");
    assert.equal(ruleForwardEmptyHeaders.credentials?.[0]?.attach_oidc_token, true);

    // 3. Top-level forwardURL with header-less transform entry
    const topForward = translateEveNetworkPolicy({
      forwardURL: "https://gateway.acme.com/top",
      attachOIDCToken: true,
      allow: {
        "corp.acme.com": [{ transform: [{ pathPrefix: "/api/" }] }],
      },
    })!;
    assert.equal(topForward.credentials?.length, 1);
    assert.equal(topForward.credentials?.[0]?.forward_url, "https://gateway.acme.com/top");
    assert.equal(topForward.credentials?.[0]?.path_prefix, "/api/");
    assert.equal(topForward.credentials?.[0]?.attach_oidc_token, true);

    // 4. Allow rule with secretRef + headerName without transform/forwardURL emits credential rule
    const directSecret = translateEveNetworkPolicy({
      allow: {
        "api.openai.com": [{ headerName: "Authorization", secretRef: "secret:OPENAI_API_KEY" }],
      },
    })!;
    assert.equal(directSecret.credentials?.length, 1);
    assert.equal(directSecret.credentials?.[0]?.header_name, "Authorization");
    assert.equal(directSecret.credentials?.[0]?.secret_ref, "secret:OPENAI_API_KEY");

    // 5. Strict mode rejects attachOIDCToken without forwardURL or headers
    assert.throws(
      () =>
        translateEveNetworkPolicy(
          {
            allow: {
              "orphan.acme.com": [{ transform: [{ attachOIDCToken: true }] }],
            },
          },
          { strict: true },
        ),
      /produced no credential rule/i,
    );
  });
});
