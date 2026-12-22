import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  buildEnvExportsPrefix,
  createRing0SandboxDefinition,
  createRing0SandboxProvider,
  DIRECT_WRITE_LIMIT_BYTES,
  parseRing0SseStream,
  RING0_SESSION_PREFIX,
  RING0_TEMPLATE_PREFIX,
  ring0SessionName,
  translateEveNetworkPolicy,
  type EveSandboxPrepareContext,
  type EveSandboxSessionContext,
} from "../src/index.js";

interface FakeSandbox {
  id: string;
  name: string;
  size: string;
  region: string;
  state: "creating" | "running" | "hibernated" | "stopped" | "error";
  nested_kvm: boolean;
  generation: number;
  node_id: string;
  ssh_command: string;
  preview_base_url: string;
  idle_hibernate_secs: number;
  hard_ttl_secs: number;
  last_state_change_unix: number;
  created_at: string;
  files: Map<string, Uint8Array>;
  from_snapshot?: string;
  env_vars?: Record<string, string>;
  network_policy?: unknown;
}

interface FakeSnapshot {
  snapshot_id: string;
  sandbox_id: string;
  label: string;
  delta_mib: number;
  uploaded_to_r2: boolean;
  created_at: string;
}

function createFakeApi() {
  const sandboxes = new Map<string, FakeSandbox>();
  const snapshots = new Map<string, FakeSnapshot>();
  const requests: { method: string; path: string; body: unknown }[] = [];
  let seq = 1;
  let simulate502OnFileErrors = false;
  let duplicateNameAllowed = true;

  const json = (status: number, data: unknown) =>
    new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });

  const fetchImpl: typeof globalThis.fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    const method = init?.method ?? "GET";
    const path = url.pathname.replace(/^\/api\/v1/, "");
    const rawBody = typeof init?.body === "string" ? init.body : undefined;
    const body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : undefined;
    requests.push({ method, path, body });

    if (method === "GET" && path === "/sandboxes") {
      return json(200, [...sandboxes.values()]);
    }
    if (method === "POST" && path === "/sandboxes") {
      const fromSnap = body?.from_snapshot as string | undefined;
      if (fromSnap) {
        const snap = snapshots.get(fromSnap);
        if (!snap) return json(404, { error: "not_found", message: `snapshot ${fromSnap} not found` });
        if (!sandboxes.has(snap.sandbox_id)) {
          return json(409, {
            error: "failed_precondition",
            message: `snapshot ${fromSnap}: cannot open '${fromSnap}': dataset does not exist`,
          });
        }
      }
      const name = body?.name as string | undefined;
      if (!duplicateNameAllowed && name) {
        const dup = [...sandboxes.values()].find((s) => s.name === name && s.state !== "stopped");
        if (dup) return json(409, { error: "conflict", message: `sandbox ${name} already exists` });
      }
      const id = `sbx-test-${seq++}`;
      const record: FakeSandbox = {
        id,
        name: name ?? id,
        size: String(body?.size ?? "micro"),
        region: "us-east",
        state: "running",
        nested_kvm: false,
        generation: 1,
        node_id: "node-1",
        ssh_command: `ring0 ssh ${id}`,
        preview_base_url: `https://on.ring0.run/s/${id}`,
        idle_hibernate_secs: Number(body?.idle_hibernate_secs ?? 0),
        hard_ttl_secs: Number(body?.hard_ttl_secs ?? 259200),
        last_state_change_unix: 1_700_000_000,
        created_at: new Date(1_700_000_000_000 + seq * 1000).toISOString(),
        files: new Map<string, Uint8Array>(),
        from_snapshot: fromSnap,
        env_vars: body?.env_vars as Record<string, string> | undefined,
        network_policy: body?.network_policy,
      };
      sandboxes.set(id, record);
      return json(201, record);
    }
    if (method === "GET" && path === "/snapshots") {
      return json(200, [...snapshots.values()]);
    }

    const match = /^\/sandboxes\/([^/]+)(?:\/(.*))?$/.exec(path);
    if (match) {
      const id = decodeURIComponent(match[1]!);
      const rest = match[2] ?? "";
      const sbx = sandboxes.get(id);
      if (!sbx) return json(404, { error: "not_found", message: `sandbox ${id} not found` });

      if (method === "GET" && rest === "") return json(200, sbx);
      if (method === "DELETE" && rest === "") {
        sandboxes.delete(id);
        return new Response(null, { status: 204 });
      }
      if (method === "POST" && rest === "stop") {
        sbx.state = "stopped";
        return json(200, { sandbox: sbx, snapshot_id: "" });
      }
      if (method === "POST" && rest === "hibernate") {
        if (sbx.state === "hibernated") {
          return json(409, {
            error: "failed_precondition",
            message: `cannot hibernate sandbox '${id}' in state SANDBOX_STATE_HIBERNATED`,
          });
        }
        sbx.state = "hibernated";
        return json(200, { sandbox: sbx, snapshot_id: `hib-${id}`, snapshot_ms: 400, local_nvme_mib: 100, r2_zstd_mib: 0 });
      }
      if (method === "POST" && rest === "wake") {
        sbx.state = "running";
        sbx.generation += 1;
        return json(200, { sandbox: sbx, wake_ms: 350, generation: sbx.generation });
      }
      if (method === "POST" && rest === "snapshots") {
        const snap: FakeSnapshot = {
          snapshot_id: `ring0/vms/${id}@${String(body?.label ?? seq)}`,
          sandbox_id: id,
          label: String(body?.label ?? ""),
          delta_mib: 120,
          uploaded_to_r2: Boolean(body?.upload_to_r2),
          created_at: new Date().toISOString(),
        };
        snapshots.set(snap.snapshot_id, snap);
        return json(201, snap);
      }
      if (method === "PUT" && rest === "network-policy") {
        sbx.network_policy = body;
        return json(200, { applied: true });
      }
      if (sbx.state === "hibernated" && (rest === "files" || rest === "commands" || rest === "commands/stream")) {
        return json(409, {
          error: "failed_precondition",
          message: `sandbox '${id}' is not running (state: SANDBOX_STATE_HIBERNATED)`,
        });
      }
      if (method === "PUT" && rest === "files") {
        if (rawBody && rawBody.length > 2 * 1024 * 1024) {
          return new Response("Failed to buffer the request body: length limit exceeded", { status: 413 });
        }
        const filePath = String(body?.path ?? "");
        const bytes =
          typeof body?.content_base64 === "string"
            ? new Uint8Array(Buffer.from(body.content_base64, "base64"))
            : new TextEncoder().encode(String(body?.content ?? ""));
        sbx.files.set(filePath, bytes);
        return json(200, { path: filePath, bytes_written: bytes.byteLength });
      }
      if (method === "GET" && rest === "files") {
        const filePath = url.searchParams.get("path") ?? "";
        if (filePath === "/workspace") {
          return simulate502OnFileErrors
            ? new Response("<html>502 Bad gateway</html>", { status: 502 })
            : json(400, { error: "invalid_path", message: "path is a directory" });
        }
        const bytes = sbx.files.get(filePath);
        if (!bytes) {
          return simulate502OnFileErrors
            ? new Response("<html>502 Bad gateway</html>", { status: 502 })
            : json(404, { error: "not_found", message: "No such file" });
        }
        return new Response(new Uint8Array(bytes), {
          status: 200,
          headers: { "content-type": "application/octet-stream" },
        });
      }
      if (method === "POST" && rest === "commands/stream") {
        const cmd = String(body?.cmd ?? "");
        const sse = [
          `event: stdout\ndata: ${JSON.stringify({ data: `stream:${cmd}\n`, done: false, duration_ms: 4, exit_code: 0 })}\n\n`,
          `event: stderr\ndata: ${JSON.stringify({ data: "err\n", done: false, duration_ms: 5, exit_code: 0 })}\n\n`,
          `event: exit\ndata: ${JSON.stringify({ data: "", done: true, duration_ms: 9, exit_code: 0 })}\n\n`,
        ].join("");
        return new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } });
      }
      if (method === "POST" && rest === "commands") {
        const cmd = String(body?.cmd ?? "");
        const stdin = typeof body?.stdin === "string" ? body.stdin : undefined;
        if (cmd.includes("if [ ! -e")) {
          const target = /^p='([^']+)'/.exec(cmd)?.[1] ?? "";
          if (target === "/workspace") return json(200, { exit_code: 44, stdout: "", stderr: "", duration_ms: 2, truncated: false });
          if (!sbx.files.has(target)) return json(200, { exit_code: 43, stdout: "", stderr: "", duration_ms: 2, truncated: false });
          return json(200, { exit_code: 0, stdout: "", stderr: "", duration_ms: 2, truncated: false });
        }
        if (cmd.startsWith("mkdir -p") && cmd.includes(": >")) {
          const tmp = /: > '([^']+)'/.exec(cmd)?.[1];
          if (tmp) sbx.files.set(tmp, new Uint8Array());
          return json(200, { exit_code: 0, stdout: "", stderr: "", duration_ms: 2, truncated: false });
        }
        if (cmd.startsWith("base64 -d >>")) {
          const tmp = />> '([^']+)'/.exec(cmd)?.[1] ?? "";
          const prev = sbx.files.get(tmp) ?? new Uint8Array();
          const chunk = Buffer.from(stdin ?? "", "base64");
          sbx.files.set(tmp, new Uint8Array(Buffer.concat([prev, chunk])));
          return json(200, { exit_code: 0, stdout: "", stderr: "", duration_ms: 3, truncated: false });
        }
        if (cmd.startsWith("mv -f --")) {
          const parts = [...cmd.matchAll(/'([^']+)'/g)].map((m) => m[1]!);
          const [src, dst] = parts;
          if (src && dst) {
            const data = sbx.files.get(src);
            if (data) sbx.files.set(dst, data);
            sbx.files.delete(src);
          }
          return json(200, { exit_code: 0, stdout: "", stderr: "", duration_ms: 2, truncated: false });
        }
        if (cmd.startsWith("rm ")) {
          const target = cmd.split("-- ").at(-1)?.replace(/^'|'$/g, "") ?? "";
          sbx.files.delete(target);
        }
        return json(200, { exit_code: 0, stdout: `ran:${cmd}`, stderr: "", duration_ms: 4, truncated: false });
      }
    }

    return json(404, { error: "not_found", message: `unhandled ${method} ${path}` });
  };

  return {
    sandboxes,
    snapshots,
    requests,
    fetchImpl,
    set502(val: boolean) {
      simulate502OnFileErrors = val;
    },
    setDuplicateNameAllowed(val: boolean) {
      duplicateNameAllowed = val;
    },
  };
}

async function readAll(stream: ReadableStream<Uint8Array>): Promise<string> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

describe("Eve 1.6 SandboxProvider (createRing0SandboxDefinition / createRing0SandboxProvider)", () => {
  it("translates wildcard open allow-maps, match.method/path.startsWith, and strict rejections", () => {
    const translated = translateEveNetworkPolicy(
      {
        allow: {
          "api.github.com": [
            {
              match: { method: ["GET", "POST"], path: { startsWith: "/repos/" } },
              transform: [{ headers: { authorization: "Bearer ghp_example" } }],
            },
          ],
          "*": [],
        },
      },
      { strict: true },
    )!;
    assert.equal(translated.outbound, "open");
    assert.deepEqual(translated.allow_domains, []);
    assert.deepEqual(translated.credentials, [
      {
        domain: "api.github.com",
        methods: ["GET", "POST"],
        path_prefix: "/repos/",
        header_name: "authorization",
        placeholder: "",
        secret_ref: "Bearer ghp_example",
        forward_url: "",
        attach_oidc_token: false,
      },
    ]);

    assert.throws(
      () => translateEveNetworkPolicy({ subnets: { deny: ["10.0.0.0/8"] } }, { strict: true }),
      /subnet/i,
    );
    assert.throws(
      () =>
        translateEveNetworkPolicy(
          {
            allow: {
              "api.github.com": [
                { match: { path: { regex: "^/v1" } }, forwardURL: "https://proxy.example" },
              ],
            },
          },
          { strict: true },
        ),
      /startsWith/i,
    );
  });

  it("handles prepare (stopped builder + orphan detection), SSE spawn with env overrides, chunked >1MB writes, 502 readFile fallback, auto-wake, and cleanup", async () => {
    const fake = createFakeApi();
    fake.set502(true);

    class FakeSessionGone extends Error {}
    class FakeTemplateMissing extends Error {
      constructor(public readonly details: { providerName: string; reason?: string; templateKey: string }) {
        super(details.reason ?? "missing");
      }
    }

    const bound = createRing0SandboxProvider({
      defineSandboxProvider: (def) => def,
      SandboxSessionGoneError: FakeSessionGone,
      SandboxTemplateNotProvisionedError: FakeTemplateMissing,
      SANDBOX_AGENT_ENV: { AI_AGENT: "eve" },
    });
    const impl = bound.environment({
      apiKey: "ring0_test",
      size: "micro",
      env: { GH_TOKEN: "ph" },
      retryAttempts: 1,
      fetch: fake.fetchImpl,
    });

    const pCtx: EveSandboxPrepareContext = {
      isEmpty: false,
      log: () => {},
      populate: async (conn) => {
        await conn.writeFiles({
          files: [{ path: "/workspace/seed.txt", content: new TextEncoder().encode("seeded") }],
        });
      },
      templateKey: () => "b".repeat(64),
    };

    const artifact = await impl.prepare(pCtx);
    assert.ok(artifact.snapshotId);
    const snap = fake.snapshots.get(artifact.snapshotId!)!;
    assert.equal(snap.label, `${RING0_TEMPLATE_PREFIX}${"b".repeat(32)}`);
    assert.equal(fake.sandboxes.get(snap.sandbox_id)?.state, "stopped");

    const reused = await impl.prepare(pCtx);
    assert.deepEqual(reused, artifact);

    const sCtx: EveSandboxSessionContext = { kind: "session", session: { id: "thread-1" } };
    const started = await impl.start(sCtx, undefined, artifact);
    assert.equal(started.state.sandboxName, ring0SessionName("thread-1", RING0_SESSION_PREFIX));

    await impl.onSessionIdle(sCtx, started.state, {});
    assert.equal(fake.sandboxes.get(started.state.sandboxId)?.state, "hibernated");
    await impl.onSessionIdle(sCtx, started.state, {});

    const proc = await started.connection.spawn({
      command: "echo ok",
      workingDirectory: "/workspace",
      env: { GH_TOKEN: "override" },
    });
    assert.deepEqual(await proc.wait(), { exitCode: 0 });
    assert.equal(fake.sandboxes.get(started.state.sandboxId)?.state, "running");
    assert.ok((await readAll(proc.stdout)).includes("export GH_TOKEN='\\''override'\\''; echo ok"));
    assert.equal(await readAll(proc.stderr), "err\n");

    const big = new Uint8Array(DIRECT_WRITE_LIMIT_BYTES + 512);
    big.fill(0x41);
    await started.connection.writeFiles({
      files: [
        { path: "/workspace/small.txt", content: new TextEncoder().encode("ok") },
        { path: "/workspace/big.bin", content: big },
      ],
    });
    const smallRead = await started.connection.readFile({ path: "/workspace/small.txt" });
    assert.equal(new TextDecoder().decode(smallRead as Uint8Array), "ok");
    const bigRead = await started.connection.readFile({ path: "/workspace/big.bin" });
    assert.equal((bigRead as Uint8Array).byteLength, big.byteLength);
    assert.equal(await started.connection.readFile({ path: "/workspace/missing.txt" }), null);
    await assert.rejects(() => started.connection.readFile({ path: "/workspace" }), /EISDIR/);

    await started.connection.removePath({ path: "/workspace/small.txt", force: false, recursive: false });
    assert.equal(await started.connection.readFile({ path: "/workspace/small.txt" }), null);

    await impl.onSessionEnd(sCtx, started.state, { reason: "completed" });
    assert.equal(fake.sandboxes.has(started.state.sandboxId), false);

    await assert.rejects(() => impl.resume(sCtx, artifact, started.state), FakeSessionGone);

    fake.sandboxes.delete(snap.sandbox_id);
    await assert.rejects(() => impl.start(sCtx, undefined, artifact), FakeTemplateMissing);
  });

  it("exposes helper utilities for env export formatting and SSE parsing", async () => {
    assert.equal(
      buildEnvExportsPrefix({ A: "1", "BAD-KEY": "x", B: "a'b" }),
      "export A='1'; export B='a'\\''b'; ",
    );
    const enc = new TextEncoder();
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(enc.encode('event: stdout\ndata: {"data":"hi"}\n\nevent: exit\ndata: {"exit_code":2}\n\n'));
        c.close();
      },
    });
    const frames = [];
    for await (const f of parseRing0SseStream(body)) frames.push(f);
    assert.deepEqual(frames, [
      { event: "stdout", data: '{"data":"hi"}' },
      { event: "exit", data: '{"exit_code":2}' },
    ]);

    const def = createRing0SandboxDefinition();
    assert.equal(def.name, "ring0");
    assert.equal(def.stateProtocolVersion, 1);
  });

  it("preserves environment options, open options, session methods, and extensions when bound to Eve's generic defineSandboxProvider", async () => {
    const ENV_SYM = Symbol("eve.env");
    interface MockSandboxSession {
      run(opts: { command: string }): PromiseLike<{ exitCode: number; stdout: string; stderr: string }>;
    }
    type MockRuntimeSession<S extends MockSandboxSession> = S & {
      delete(): Promise<void>;
      stop(): Promise<void>;
    };
    interface MockSandboxEnv<Open, Session extends MockSandboxSession> {
      readonly [ENV_SYM]: true;
      readonly provider: string;
      open(options?: Open): Promise<MockRuntimeSession<Session>>;
    }
    interface MockSandboxProvider<EnvOpts, OpenOpts, Session extends MockSandboxSession> {
      readonly name: string;
      environment(
        options?: Readonly<
          EnvOpts & {
            readonly prepare?: (sandbox: Session) => void | Promise<void>;
            readonly idleTimeoutMs?: number | false;
          }
        >,
      ): MockSandboxEnv<OpenOpts, Session>;
    }
    class StrictTemplateNotProvisionedError extends Error {
      readonly providerName: string;
      readonly templateKey: string;
      constructor(input: { readonly providerName: string; readonly reason?: string; readonly templateKey: string }) {
        super(input.reason ?? input.templateKey);
        this.providerName = input.providerName;
        this.templateKey = input.templateKey;
      }
    }
    function genericDefineSandboxProvider<
      EnvOpts extends object = object,
      OpenOpts extends object | undefined = undefined,
      _Artifact = unknown,
      _State = unknown,
      Ext extends object = object,
    >(def: {
      readonly name: string;
      environment(options: EnvOpts): unknown;
    }): MockSandboxProvider<EnvOpts, OpenOpts, MockSandboxSession & Ext> {
      return {
        name: def.name,
        environment: () => ({
          [ENV_SYM]: true as const,
          provider: def.name,
          open: async () =>
            ({
              run: async () => ({ exitCode: 0, stdout: "", stderr: "" }),
              delete: async () => {},
              stop: async () => {},
            }) as unknown as MockRuntimeSession<MockSandboxSession & Ext>,
        }),
      };
    }

    const Ring0Sandbox = createRing0SandboxProvider({
      defineSandboxProvider: genericDefineSandboxProvider,
      SandboxTemplateNotProvisionedError: StrictTemplateNotProvisionedError,
    });
    const env = Ring0Sandbox.environment({
      size: "micro",
      idleTimeoutMs: 60_000,
      idleHibernateSecs: 180,
      prepare: async (sandbox) => {
        const res = await sandbox.run({ command: "true" });
        const url: string = sandbox.previewUrl(3000);
        assert.equal(res.exitCode, 0);
        assert.equal(typeof url, "string");
      },
    });
    assert.equal(env[ENV_SYM], true);
    assert.equal(env.provider, "ring0");
    const opened = await env.open({ size: "small" });
    assert.equal(typeof opened.delete, "function");
    assert.equal(typeof opened.run, "function");
  });
});
