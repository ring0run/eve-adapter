/**
 * Eve 1.6 custom sandbox provider implementation (`defineSandboxProvider`) backed by ring0.run.
 *
 * Designed with zero third-party runtime dependencies so it works directly with `eve/sandbox/provider`:
 *
 * ```ts
 * import { defineSandbox } from "eve/sandbox";
 * import * as eveProvider from "eve/sandbox/provider";
 * import { createRing0SandboxProvider } from "@ring0/eve-adapter";
 *
 * export const Ring0Sandbox = createRing0SandboxProvider(eveProvider);
 * export const environment = Ring0Sandbox.environment({ size: "micro" });
 * export default defineSandbox(() => environment.open());
 * ```
 */

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { posix } from "node:path";
import {
  Ring0Client,
  Ring0Error,
  type NetworkPolicy,
  type Sandbox,
  type SandboxSize,
} from "@ring0/sdk";
import {
  translateEveNetworkPolicy,
  type EveNetworkPolicy,
} from "./index.js";

export const RING0_SESSION_PREFIX = "eve-sbx-ring0-";
export const RING0_TEMPLATE_PREFIX = "eve-sbx-tpl-ring0-";
export const DIRECT_WRITE_LIMIT_BYTES = 1_000_000;

const DEFAULT_WORKSPACE_ROOT = "/workspace";
const DEFAULT_SIZE: SandboxSize = "micro";
const DEFAULT_IDLE_HIBERNATE_SECS = 0;
const DEFAULT_HARD_TTL_SECS = 3 * 86_400;
const DEFAULT_COMMAND_TIMEOUT_SECS = 600;
const MAX_READ_BYTES = 55 * 1024 * 1024;
const CHUNK_RAW_BYTES = 384 * 1024;
const PID_FILE_PREFIX = "/tmp/.eve-sbx-spawn-";
const SHELL_IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

const OPEN_POLICY: NetworkPolicy = {
  outbound: "open",
  inbound: "ring0-only",
  allow_domains: [],
  credentials: [],
  budgets: [],
  approvals: [],
};

export type EveSandboxJson =
  | null
  | boolean
  | number
  | string
  | readonly EveSandboxJson[]
  | { readonly [key: string]: EveSandboxJson };

export interface EveSandboxProcess {
  readonly pid?: number;
  readonly stdin?: WritableStream<Uint8Array>;
  readonly stdout: ReadableStream<Uint8Array>;
  readonly stderr: ReadableStream<Uint8Array>;
  wait(): PromiseLike<{ readonly exitCode: number }>;
  kill(): PromiseLike<void>;
}

export interface EveSandboxConnection<Extensions extends object = Record<string, never>> {
  readonly workspaceRoot?: string;
  spawn(options: {
    readonly signal?: AbortSignal;
    readonly stdin?: boolean;
    readonly command: string;
    readonly env: Readonly<Record<string, string>>;
    readonly workingDirectory: string;
  }): Promise<EveSandboxProcess>;
  readFile(options: {
    readonly signal?: AbortSignal;
    readonly path: string;
  }): Promise<Uint8Array | ReadableStream<Uint8Array> | null>;
  writeFiles(options: {
    readonly signal?: AbortSignal;
    readonly files: readonly { readonly content: Uint8Array; readonly path: string }[];
  }): Promise<void>;
  removePath(options: {
    readonly signal?: AbortSignal;
    readonly force?: boolean;
    readonly path: string;
    readonly recursive?: boolean;
  }): Promise<void>;
  stop(): Promise<void>;
  close?(): Promise<void>;
  readonly extensions?: Extensions;
}

export interface EveSandboxSessionContext {
  readonly session: { readonly id: string };
  readonly kind: "session" | "tool-session";
}

export interface EveSandboxPrepareContext {
  readonly isEmpty: boolean;
  log(message: string): void;
  populate(connection: EveSandboxConnection<object>): Promise<void>;
  templateKey(identity: Readonly<Record<string, unknown>>): string;
}

export interface EveSandboxSessionIdleOptions {
  readonly signal?: AbortSignal;
}

export interface EveSandboxSessionEndOptions {
  readonly signal?: AbortSignal;
  readonly reason: string;
}

export type Ring0ProviderPolicyInput = EveNetworkPolicy | NetworkPolicy;

export interface Ring0SandboxEnvironmentOptions {
  readonly apiKey?: string;
  readonly apiUrl?: string;
  readonly edgeUrl?: string;
  readonly size?: SandboxSize;
  readonly idleHibernateSecs?: number;
  readonly hardTtlSecs?: number;
  readonly commandTimeoutSecs?: number;
  readonly env?: Readonly<Record<string, string>>;
  readonly networkPolicy?: Ring0ProviderPolicyInput;
  readonly workspaceRoot?: string;
  readonly archiveTemplateSnapshots?: boolean;
  readonly namePrefix?: string;
  readonly templatePrefix?: string;
  readonly retryAttempts?: number;
  readonly retryBaseMs?: number;
  readonly fetch?: typeof globalThis.fetch;
}

export interface Ring0SandboxOpenOptions {
  readonly env?: Readonly<Record<string, string>>;
  readonly networkPolicy?: Ring0ProviderPolicyInput;
  readonly size?: SandboxSize;
  readonly idleHibernateSecs?: number;
  readonly hardTtlSecs?: number;
  readonly commandTimeoutSecs?: number;
}

export interface Ring0SandboxExtensions {
  readonly sandboxId: string;
  readonly name: string;
  readonly previewUrl: (port: number, subpath?: string) => string;
  readonly setNetworkPolicy: (policy: Ring0ProviderPolicyInput) => Promise<void>;
  readonly hibernate: () => Promise<void>;
}

export interface Ring0PreparedArtifact {
  readonly snapshotId: string | null;
  readonly [key: string]: EveSandboxJson;
}

export interface Ring0SessionState {
  readonly version: 1;
  readonly sandboxId: string;
  readonly sandboxName: string;
  readonly [key: string]: EveSandboxJson;
}

export interface EveProviderErrorFactories {
  readonly SANDBOX_AGENT_ENV?: Readonly<Record<string, string>>;
  readonly SandboxSessionGoneError?: new (message: string) => Error;
  readonly SandboxTemplateNotProvisionedError?: new (options: {
    readonly providerName: string;
    readonly reason?: string;
    readonly templateKey: string;
  }) => Error;
}

export interface Ring0EveSandboxProvider<Env, Session> {
  readonly name: string;
  environment(
    options?: Readonly<
      Ring0SandboxEnvironmentOptions & {
        readonly prepare?: (sandbox: Session) => void | Promise<void>;
        readonly idleTimeoutMs?: number | false;
      }
    >,
  ): Env;
}

export type BoundRing0SandboxProvider<RawProvider> = RawProvider extends {
  readonly name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  environment(...args: any[]): infer DefaultEnv;
}
  ? DefaultEnv extends {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      open(...args: any[]): Promise<infer RawSession>;
    }
    ? {
        readonly name: string;
        environment(
          options?: Readonly<
            Ring0SandboxEnvironmentOptions & {
              readonly prepare?: (
                sandbox: Omit<RawSession, "delete" | "stop"> & Ring0SandboxExtensions,
              ) => void | Promise<void>;
              readonly idleTimeoutMs?: number | false;
            }
          >,
        ): Omit<DefaultEnv, "open"> & {
          open(
            options?: Readonly<Ring0SandboxOpenOptions>,
          ): Promise<RawSession & Ring0SandboxExtensions>;
        };
      }
    : RawProvider
  : RawProvider;

export interface Ring0SandboxProviderDefinition {
  readonly name: "ring0";
  readonly stateProtocolVersion: 1;
  environment(options: Ring0SandboxEnvironmentOptions): {
    readonly toolSessions: true;
    prepare(ctx: EveSandboxPrepareContext): Promise<Ring0PreparedArtifact>;
    start(
      ctx: EveSandboxSessionContext,
      options: Readonly<Ring0SandboxOpenOptions> | undefined,
      artifact: Readonly<Ring0PreparedArtifact>,
    ): Promise<{
      readonly connection: EveSandboxConnection<Ring0SandboxExtensions>;
      readonly state: Ring0SessionState;
    }>;
    resume(
      ctx: EveSandboxSessionContext,
      artifact: Readonly<Ring0PreparedArtifact>,
      state: Readonly<Ring0SessionState>,
    ): Promise<EveSandboxConnection<Ring0SandboxExtensions>>;
    onSessionIdle(
      ctx: EveSandboxSessionContext,
      state: Readonly<Ring0SessionState> | null,
      options: EveSandboxSessionIdleOptions,
    ): Promise<void>;
    onSessionEnd(
      ctx: EveSandboxSessionContext,
      state: Readonly<Ring0SessionState> | null,
      options: EveSandboxSessionEndOptions,
    ): Promise<void>;
  };
}

class DefaultSessionGoneError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SandboxSessionGoneError";
  }
}

class DefaultTemplateNotProvisionedError extends Error {
  readonly providerName: string;
  readonly templateKey: string;

  constructor(options: { readonly providerName: string; readonly reason?: string; readonly templateKey: string }) {
    super(options.reason ?? `Sandbox template ${options.templateKey} is not provisioned.`);
    this.name = "SandboxTemplateNotProvisionedError";
    this.providerName = options.providerName;
    this.templateKey = options.templateKey;
  }
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** Deterministic, bounded ring0 sandbox name derived solely from `sessionId` and prefix. */
export function ring0SessionName(sessionId: string, prefix = RING0_SESSION_PREFIX): string {
  const hash = createHash("sha256").update(sessionId).digest("hex").slice(0, 32);
  return `${prefix}${hash}`;
}

/** Export statements run inside `bash -lc` so per-call `env` always overrides boot `env_vars`. */
export function buildEnvExportsPrefix(env?: Readonly<Record<string, string>>): string {
  if (!env) return "";
  const parts: string[] = [];
  for (const [key, value] of Object.entries(env)) {
    if (!SHELL_IDENT.test(key)) continue;
    parts.push(`export ${key}=${shellQuote(value)}`);
  }
  return parts.length > 0 ? `${parts.join("; ")}; ` : "";
}

interface ParsedSseFrame {
  readonly event: string;
  readonly data: string;
}

/** Parse Server-Sent Events emitted by `POST /api/v1/sandboxes/{id}/commands/stream`. */
export async function* parseRing0SseStream(
  body: ReadableStream<Uint8Array>,
): AsyncGenerator<ParsedSseFrame, void, void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let eventName = "";
  let dataLines: string[] = [];

  const flush = (): ParsedSseFrame | undefined => {
    if (!eventName && dataLines.length === 0) return undefined;
    const frame = { event: eventName || "message", data: dataLines.join("\n") };
    eventName = "";
    dataLines = [];
    return frame;
  };

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      for (;;) {
        const idx = buffer.indexOf("\n");
        if (idx < 0) break;
        const line = buffer.slice(0, idx).replace(/\r$/, "");
        buffer = buffer.slice(idx + 1);
        if (line === "") {
          const frame = flush();
          if (frame) yield frame;
          continue;
        }
        if (line.startsWith(":")) continue;
        if (line.startsWith("event:")) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          const rest = line.slice(5);
          dataLines.push(rest.startsWith(" ") ? rest.slice(1) : rest);
        }
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      for (const rawLine of buffer.split(/\r?\n/)) {
        if (rawLine.startsWith("event:")) eventName = rawLine.slice(6).trim();
        else if (rawLine.startsWith("data:")) {
          const rest = rawLine.slice(5);
          dataLines.push(rest.startsWith(" ") ? rest.slice(1) : rest);
        }
      }
    }
    const tail = flush();
    if (tail) yield tail;
  } finally {
    reader.releaseLock();
  }
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseArtifact(value: unknown): Ring0PreparedArtifact {
  if (!isObjectRecord(value)) return { snapshotId: null };
  if (value.snapshotId !== undefined && value.snapshotId !== null && typeof value.snapshotId !== "string") {
    throw new Error("Invalid ring0 prepared sandbox artifact: snapshotId must be a string.");
  }
  return { snapshotId: typeof value.snapshotId === "string" ? value.snapshotId : null };
}

function parseSessionState(value: unknown): Ring0SessionState | null {
  if (!isObjectRecord(value)) return null;
  if (value.version !== 1) return null;
  if (typeof value.sandboxId !== "string" || typeof value.sandboxName !== "string") return null;
  return { version: 1, sandboxId: value.sandboxId, sandboxName: value.sandboxName };
}

function isNotFoundError(error: unknown): boolean {
  if (!(error instanceof Ring0Error)) return false;
  if (error.status === 404) return true;
  const text = `${error.code} ${error.message}`.toLowerCase();
  return text.includes("not_found") || text.includes("not found") || text.includes("no such file");
}

function isHibernatedPrecondition(error: unknown): boolean {
  return error instanceof Ring0Error && error.status === 409 && error.message.toUpperCase().includes("HIBERNATED");
}

function isAlreadyHibernatedOrStopped(error: unknown): boolean {
  if (!(error instanceof Ring0Error)) return false;
  if (error.status === 404) return true;
  const text = `${error.code} ${error.message}`.toLowerCase();
  return (
    text.includes("sandbox_state_hibernated") ||
    text.includes("sandbox_state_stopped") ||
    text.includes("already hibernated") ||
    text.includes("cannot hibernate") ||
    text.includes("not running") ||
    text.includes("invalid_state")
  );
}

function isSnapshotMissingError(error: unknown): boolean {
  if (!(error instanceof Ring0Error)) return false;
  const text = `${error.code} ${error.message}`.toLowerCase();
  if ((error.status === 404 || error.status === 400) && text.includes("snapshot")) return true;
  if (error.status === 409 && (text.includes("dataset does not exist") || text.includes("snapshot"))) {
    return true;
  }
  return false;
}

function isLiveState(state: Sandbox["state"]): boolean {
  return state !== "stopped" && state !== "error";
}

function sortOldestFirst(sandboxes: readonly Sandbox[]): Sandbox[] {
  return [...sandboxes].sort((a, b) => {
    const diff = Date.parse(a.created_at) - Date.parse(b.created_at);
    if (!Number.isNaN(diff) && diff !== 0) return diff;
    return a.id.localeCompare(b.id);
  });
}

function makeKillTreeCommand(pidFile: string): string {
  const quoted = shellQuote(pidFile);
  return [
    `target="$(cat ${quoted} 2>/dev/null)" || exit 0`,
    `[ -n "$target" ] || exit 0`,
    `kill_tree() {`,
    `  local parent="$1" dir child ppid line`,
    `  for dir in /proc/[0-9]*; do`,
    `    child="\${dir#/proc/}"`,
    `    ppid=""`,
    `    while IFS= read -r line; do`,
    `      case "$line" in PPid:*) ppid="\${line#PPid:}"; ppid="\${ppid//[^0-9]/}"; break ;; esac`,
    `    done < "$dir/status" 2>/dev/null`,
    `    [ "$ppid" = "$parent" ] && kill_tree "$child"`,
    `  done`,
    `  kill -9 "$parent" 2>/dev/null || true`,
    `}`,
    `kill_tree "$target"`,
    `rm -f ${quoted}`,
    `exit 0`,
  ].join("\n");
}

const NATIVE_ONLY_POLICY_KEYS: ReadonlySet<string> = new Set([
  "l7_rules",
  "git_rules",
  "postgres_rules",
  "ssh_rules",
  "redis_rules",
  "mysql_rules",
  "mongo_rules",
  "kafka_rules",
  "budget_group_id",
  "learn_window_secs",
  "learn_started_unix",
  "learn_until_unix",
  "auto_locked_unix",
  "observed_domains",
  "doom_loop_guard",
  "vcr",
  "dlp",
  "upstream_proxy",
]);

const SHARED_POLICY_KEYS: ReadonlySet<string> = new Set([
  "outbound",
  "inbound",
  "allow_domains",
  "credentials",
  "budgets",
  "approvals",
]);

const EVE_ONLY_POLICY_KEYS: ReadonlySet<string> = new Set([
  "mode",
  "allow",
  "subnets",
  "allowDomains",
  "transformHeaders",
  "transform_headers",
  "forward",
  "forwardRules",
  "methods",
  "pathPrefix",
  "path_prefix",
  "forwardURL",
  "forward_url",
  "attachOIDCToken",
  "attach_oidc_token",
]);

const EVE_ONLY_CREDENTIAL_KEYS: ReadonlySet<string> = new Set([
  "pathPrefix",
  "headerName",
  "secretRef",
  "forwardURL",
  "attachOIDCToken",
]);

const EVE_ONLY_BUDGET_KEYS: ReadonlySet<string> = new Set([
  "maxRequests",
  "windowSecs",
  "pathPrefix",
]);

const EVE_ONLY_APPROVAL_KEYS: ReadonlySet<string> = new Set([
  "webhookUrl",
  "timeoutSecs",
  "pathPrefix",
]);

const NATIVE_OUTBOUND_VALUES: ReadonlySet<string> = new Set(["open", "allow", "deny", "learn"]);
const EVE_ONLY_OUTBOUND_VALUES: ReadonlySet<string> = new Set(["allow-all", "deny-all", "custom"]);

function arrayItemsHaveAnyKey(items: unknown, keys: ReadonlySet<string>): boolean {
  if (!Array.isArray(items)) return false;
  for (const item of items) {
    if (item && typeof item === "object" && !Array.isArray(item)) {
      for (const k of Object.keys(item as Record<string, unknown>)) {
        if (keys.has(k) && (item as Record<string, unknown>)[k] !== undefined) {
          return true;
        }
      }
    }
  }
  return false;
}

function resolveNetworkPolicy(policy: Ring0ProviderPolicyInput | undefined): NetworkPolicy | undefined {
  if (policy === undefined) return undefined;
  if (typeof policy === "string") {
    return translateEveNetworkPolicy(policy, { strict: true });
  }
  if (typeof policy !== "object" || policy === null || Array.isArray(policy)) {
    throw new Error("networkPolicy must be a policy object or shorthand string");
  }

  const record = policy as Record<string, unknown>;
  let hasNativeOnlyKey = false;
  let hasEveOnlySignal = false;

  for (const [key, value] of Object.entries(record)) {
    if (value === undefined) continue;
    if (NATIVE_ONLY_POLICY_KEYS.has(key)) {
      hasNativeOnlyKey = true;
    } else if (EVE_ONLY_POLICY_KEYS.has(key)) {
      hasEveOnlySignal = true;
    } else if (!SHARED_POLICY_KEYS.has(key)) {
      throw new Error(`Unknown networkPolicy key "${key}"`);
    }
  }

  if (typeof record.outbound === "string" && EVE_ONLY_OUTBOUND_VALUES.has(record.outbound)) {
    hasEveOnlySignal = true;
  }
  if (
    arrayItemsHaveAnyKey(record.credentials, EVE_ONLY_CREDENTIAL_KEYS) ||
    arrayItemsHaveAnyKey(record.budgets, EVE_ONLY_BUDGET_KEYS) ||
    arrayItemsHaveAnyKey(record.approvals, EVE_ONLY_APPROVAL_KEYS)
  ) {
    hasEveOnlySignal = true;
  }

  if (hasNativeOnlyKey && hasEveOnlySignal) {
    throw new Error(
      "Cannot mix native Ring0 NetworkPolicy fields with Eve networkPolicy fields in the same policy object",
    );
  }

  if (hasEveOnlySignal) {
    return translateEveNetworkPolicy(policy as EveNetworkPolicy, { strict: true });
  }

  const nativePolicy = policy as NetworkPolicy;
  if (nativePolicy.outbound !== undefined && !NATIVE_OUTBOUND_VALUES.has(String(nativePolicy.outbound))) {
    throw new Error(`Unsupported ring0 networkPolicy outbound mode: "${String(nativePolicy.outbound)}"`);
  }

  const hasAllowSignals =
    (nativePolicy.allow_domains?.length ?? 0) > 0 || (nativePolicy.credentials?.length ?? 0) > 0;
  return {
    ...nativePolicy,
    outbound: nativePolicy.outbound ?? (hasAllowSignals ? "allow" : "open"),
    inbound: nativePolicy.inbound ?? "ring0-only",
    allow_domains: [...(nativePolicy.allow_domains ?? [])],
    credentials: [...(nativePolicy.credentials ?? [])],
    budgets: [...(nativePolicy.budgets ?? [])],
    approvals: [...(nativePolicy.approvals ?? [])],
  };
}

async function runLimited<T>(items: readonly T[], width: number, fn: (item: T) => Promise<void>): Promise<void> {
  let index = 0;
  const worker = async () => {
    while (index < items.length) {
      const current = items[index++];
      if (current !== undefined) await fn(current);
    }
  };
  await Promise.all(Array.from({ length: Math.min(width, items.length) }, worker));
}

/**
 * Create an Eve 1.6 `SandboxProviderDefinition` backed by `ring0.run`.
 * Pass the returned definition directly into `defineSandboxProvider()` from `eve/sandbox/provider`,
 * or use `createRing0SandboxProvider(eveProvider)`.
 */
export function createRing0SandboxDefinition(
  eve: EveProviderErrorFactories = {},
): Ring0SandboxProviderDefinition {
  const SessionGoneCtor = eve.SandboxSessionGoneError ?? DefaultSessionGoneError;
  const TemplateMissingCtor = eve.SandboxTemplateNotProvisionedError ?? DefaultTemplateNotProvisionedError;
  const agentEnv = eve.SANDBOX_AGENT_ENV ?? { AI_AGENT: "eve" };

  async function ensureAwake(
    client: Ring0Client,
    sandbox: Sandbox,
    signal?: AbortSignal,
  ): Promise<Sandbox> {
    if (sandbox.state === "running") return sandbox;
    if (sandbox.state === "hibernated") {
      return (await client.wakeSandbox(sandbox.id, { reason: "clean_hibernate" }, signal)).sandbox;
    }
    if (sandbox.state === "creating") {
      for (let attempt = 0; attempt < 20; attempt += 1) {
        const current = await client.getSandbox(sandbox.id, signal);
        if (current.state === "running") return current;
        if (current.state === "hibernated") {
          return (await client.wakeSandbox(current.id, { reason: "clean_hibernate" }, signal)).sandbox;
        }
        if (!isLiveState(current.state)) {
          throw new SessionGoneCtor(`Ring0 sandbox "${sandbox.id}" entered state "${current.state}".`);
        }
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
    }
    throw new SessionGoneCtor(`Ring0 sandbox "${sandbox.id}" is in state "${sandbox.state}".`);
  }

  function createConnection(
    client: Ring0Client,
    sandboxId: string,
    sandboxName: string,
    workspaceRoot: string,
    commandTimeoutSecs: number,
  ): EveSandboxConnection<Ring0SandboxExtensions> {
    const encoder = new TextEncoder();

    async function withAutoWake<T>(action: () => Promise<T>, signal?: AbortSignal): Promise<T> {
      try {
        return await action();
      } catch (error) {
        if (!isHibernatedPrecondition(error)) throw error;
        await client.wakeSandbox(sandboxId, { reason: "clean_hibernate" }, signal);
        return await action();
      }
    }

    async function killRemote(pidFile: string): Promise<void> {
      await client.exec(sandboxId, { cmd: makeKillTreeCommand(pidFile), timeout_secs: 10 }).catch(() => {});
    }

    async function writeLargeFile(path: string, content: Uint8Array, signal?: AbortSignal): Promise<void> {
      const dir = posix.dirname(path);
      const tmp = `${dir}/.ring0-upload-${randomBytes(6).toString("hex")}.tmp`;
      const mk = await withAutoWake(
        () =>
          client.exec(
            sandboxId,
            { cmd: `mkdir -p -- ${shellQuote(dir)} && : > ${shellQuote(tmp)}`, timeout_secs: 30 },
            signal,
          ),
        signal,
      );
      if (mk.exit_code !== 0) {
        throw new Error(`Failed to prepare upload for "${path}": ${mk.stderr || mk.stdout}`);
      }
      try {
        for (let offset = 0; offset < content.byteLength; offset += CHUNK_RAW_BYTES) {
          const slice = content.subarray(offset, Math.min(offset + CHUNK_RAW_BYTES, content.byteLength));
          const b64 = Buffer.from(slice.buffer, slice.byteOffset, slice.byteLength).toString("base64");
          const step = await withAutoWake(
            () =>
              client.exec(
                sandboxId,
                { cmd: `base64 -d >> ${shellQuote(tmp)}`, stdin: b64, timeout_secs: 60 },
                signal,
              ),
            signal,
          );
          if (step.exit_code !== 0) {
            throw new Error(`Failed to write chunk for "${path}": ${step.stderr || step.stdout}`);
          }
        }
        const mv = await withAutoWake(
          () =>
            client.exec(
              sandboxId,
              { cmd: `mv -f -- ${shellQuote(tmp)} ${shellQuote(path)}`, timeout_secs: 30 },
              signal,
            ),
          signal,
        );
        if (mv.exit_code !== 0) {
          throw new Error(`Failed to finalize "${path}": ${mv.stderr || mv.stdout}`);
        }
      } catch (error) {
        await client.exec(sandboxId, { cmd: `rm -f -- ${shellQuote(tmp)}`, timeout_secs: 10 }).catch(() => {});
        throw error;
      }
    }

    return {
      workspaceRoot,
      extensions: {
        sandboxId,
        name: sandboxName,
        previewUrl: (port, subpath) => client.previewUrl(sandboxId, port, subpath),
        setNetworkPolicy: async (policy) => {
          const translated = resolveNetworkPolicy(policy);
          if (!translated) throw new Error("networkPolicy is required");
          await withAutoWake(() => client.updateNetworkPolicy(sandboxId, translated));
        },
        hibernate: async () => {
          try {
            await client.hibernateSandbox(sandboxId);
          } catch (error) {
            if (!isAlreadyHibernatedOrStopped(error)) throw error;
          }
        },
      },
      async spawn(options): Promise<EveSandboxProcess> {
        if (options.signal?.aborted) {
          throw options.signal.reason ?? new DOMException("The operation was aborted.", "AbortError");
        }
        if (options.stdin === true) {
          throw new Error("The ring0 sandbox provider does not support interactive stdin on spawn.");
        }
        const pidFile = `${PID_FILE_PREFIX}${randomUUID()}.pid`;
        const quotedPid = shellQuote(pidFile);
        const innerCommand = `${buildEnvExportsPrefix(options.env)}${options.command}`;
        const wrapped = `echo "$$" > ${quotedPid}; bash -lc ${shellQuote(innerCommand)}; status=$?; rm -f ${quotedPid}; exit $status`;
        const envPayload = Object.keys(options.env).length > 0 ? { ...options.env } : undefined;

        const controller = new AbortController();
        let killed = false;
        const kill = async () => {
          if (killed) return;
          killed = true;
          controller.abort();
          await killRemote(pidFile);
        };
        const onAbort = () => {
          void kill();
        };
        options.signal?.addEventListener("abort", onAbort, { once: true });
        const runSignal =
          options.signal && typeof AbortSignal.any === "function"
            ? AbortSignal.any([options.signal, controller.signal])
            : controller.signal;

        let stdoutCtrl: ReadableStreamDefaultController<Uint8Array> | undefined;
        let stderrCtrl: ReadableStreamDefaultController<Uint8Array> | undefined;
        let stdoutClosed = false;
        let stderrClosed = false;

        const enqueueStdout = (chunk: Uint8Array) => {
          if (stdoutClosed || !stdoutCtrl) return;
          try {
            stdoutCtrl.enqueue(chunk);
          } catch {
            stdoutClosed = true;
          }
        };
        const enqueueStderr = (chunk: Uint8Array) => {
          if (stderrClosed || !stderrCtrl) return;
          try {
            stderrCtrl.enqueue(chunk);
          } catch {
            stderrClosed = true;
          }
        };
        const closeStreams = () => {
          if (!stdoutClosed) {
            stdoutClosed = true;
            try {
              stdoutCtrl?.close();
            } catch {
              // Stream was already cancelled or closed by consumer.
            }
          }
          if (!stderrClosed) {
            stderrClosed = true;
            try {
              stderrCtrl?.close();
            } catch {
              // Stream was already cancelled or closed by consumer.
            }
          }
        };
        const failStreams = (error: unknown) => {
          if (!stdoutClosed) {
            stdoutClosed = true;
            try {
              stdoutCtrl?.error(error);
            } catch {
              // Stream was already cancelled or closed by consumer.
            }
          }
          if (!stderrClosed) {
            stderrClosed = true;
            try {
              stderrCtrl?.error(error);
            } catch {
              // Stream was already cancelled or closed by consumer.
            }
          }
        };

        const stdout = new ReadableStream<Uint8Array>({
          start(c) {
            stdoutCtrl = c;
          },
          cancel() {
            stdoutClosed = true;
          },
        });
        const stderr = new ReadableStream<Uint8Array>({
          start(c) {
            stderrCtrl = c;
          },
          cancel() {
            stderrClosed = true;
          },
        });

        const response = await withAutoWake(
          () =>
            client
              .execStream(
                sandboxId,
                { cmd: wrapped, cwd: options.workingDirectory, env: envPayload, timeout_secs: commandTimeoutSecs },
                runSignal,
              )
              .catch(async (error: unknown) => {
                if (error instanceof Ring0Error && error.status === 404) {
                  const jsonRes = await client.exec(
                    sandboxId,
                    { cmd: wrapped, cwd: options.workingDirectory, env: envPayload, timeout_secs: commandTimeoutSecs },
                    runSignal,
                  );
                  return new Response(JSON.stringify(jsonRes), {
                    status: 200,
                    headers: { "content-type": "application/json" },
                  });
                }
                throw error;
              }),
          runSignal,
        );

        const contentType = response.headers.get("content-type") ?? "";
        const waitPromise = (async (): Promise<{ exitCode: number }> => {
          try {
            if (contentType.includes("text/event-stream") && response.body) {
              let exitCode: number | undefined;
              let sawExitFrame = false;
              for await (const frame of parseRing0SseStream(response.body)) {
                const payload = frame.data
                  ? (JSON.parse(frame.data) as { readonly data?: string; readonly exit_code?: number })
                  : {};
                if (frame.event === "stdout" && payload.data) {
                  enqueueStdout(encoder.encode(payload.data));
                } else if (frame.event === "stderr" && payload.data) {
                  enqueueStderr(encoder.encode(payload.data));
                } else if (frame.event === "exit") {
                  if (typeof payload.exit_code !== "number" || !Number.isFinite(payload.exit_code)) {
                    throw new Error("Ring0 exec stream emitted an exit event without a numeric exit_code");
                  }
                  exitCode = payload.exit_code;
                  sawExitFrame = true;
                }
              }
              if (!sawExitFrame || exitCode === undefined) {
                throw new Error("Ring0 exec stream ended unexpectedly without a terminal exit status");
              }
              closeStreams();
              return { exitCode };
            }
            const result = (await response.json()) as {
              readonly exit_code: number;
              readonly stdout: string;
              readonly stderr: string;
            };
            if (result.stdout) enqueueStdout(encoder.encode(result.stdout));
            if (result.stderr) enqueueStderr(encoder.encode(result.stderr));
            closeStreams();
            return { exitCode: result.exit_code };
          } catch (error) {
            failStreams(error);
            throw error;
          } finally {
            options.signal?.removeEventListener("abort", onAbort);
          }
        })();
        waitPromise.catch(() => {});

        return {
          stdout,
          stderr,
          wait: () => waitPromise,
          kill,
        };
      },
      async readFile({ signal, path }) {
        try {
          return await withAutoWake(
            () => client.readFile(sandboxId, path, { max_bytes: MAX_READ_BYTES, raw: true }, signal),
            signal,
          );
        } catch (error) {
          if (!(error instanceof Ring0Error)) throw error;
          if (error.status !== 404 && error.status !== 400 && error.status !== 502) throw error;
          const probe = await withAutoWake(
            () =>
              client.exec(
                sandboxId,
                {
                  cmd: `p=${shellQuote(path)}; if [ ! -e "$p" ]; then exit 43; elif [ -d "$p" ]; then exit 44; else exit 0; fi`,
                  timeout_secs: 15,
                },
                signal,
              ),
            signal,
          );
          if (probe.exit_code === 43) return null;
          if (probe.exit_code === 44) {
            throw new Error(`EISDIR: illegal operation on a directory, read "${path}"`);
          }
          throw error;
        }
      },
      async writeFiles({ signal, files }) {
        if (files.length === 0) return;
        await runLimited(files, 4, async (file) => {
          if (file.content.byteLength > DIRECT_WRITE_LIMIT_BYTES) {
            await writeLargeFile(file.path, file.content, signal);
            return;
          }
          await withAutoWake(
            () => client.writeFile(sandboxId, { path: file.path, content: file.content }, signal),
            signal,
          );
        });
      },
      async removePath({ signal, force, path, recursive }) {
        const flags = `${recursive ? "r" : ""}${force ? "f" : ""}`;
        const cmd = flags ? `rm -${flags} -- ${shellQuote(path)}` : `rm -- ${shellQuote(path)}`;
        const result = await withAutoWake(
          () => client.exec(sandboxId, { cmd, timeout_secs: 30 }, signal),
          signal,
        );
        if (result.exit_code !== 0) {
          throw new Error(`Failed to remove "${path}" from ring0 sandbox: ${result.stderr || result.stdout}`);
        }
      },
      async stop() {
        try {
          await client.hibernateSandbox(sandboxId);
        } catch (error) {
          if (!isAlreadyHibernatedOrStopped(error)) throw error;
        }
      },
      async close() {},
    };
  }

  return {
    name: "ring0",
    stateProtocolVersion: 1,
    environment(options) {
      const workspaceRoot = options.workspaceRoot ?? DEFAULT_WORKSPACE_ROOT;
      const defaultSize = options.size ?? DEFAULT_SIZE;
      const defaultIdleHibernateSecs = options.idleHibernateSecs ?? DEFAULT_IDLE_HIBERNATE_SECS;
      const defaultHardTtlSecs = options.hardTtlSecs ?? DEFAULT_HARD_TTL_SECS;
      const commandTimeoutSecs = options.commandTimeoutSecs ?? DEFAULT_COMMAND_TIMEOUT_SECS;
      const archiveTemplateSnapshots = options.archiveTemplateSnapshots ?? true;
      const namePrefix = options.namePrefix ?? RING0_SESSION_PREFIX;
      const templatePrefix = options.templatePrefix ?? RING0_TEMPLATE_PREFIX;

      const getClient = (retryAttempts = options.retryAttempts ?? 5): Ring0Client => {
        const apiKey = options.apiKey ?? process.env.RING0_API_KEY?.trim() ?? "";
        if (!apiKey) {
          throw new Error("RING0_API_KEY is required to run the ring0 sandbox provider.");
        }
        return new Ring0Client({
          apiKey,
          apiUrl: options.apiUrl ?? process.env.RING0_API_URL,
          edgeUrl: options.edgeUrl ?? process.env.RING0_EDGE_URL,
          retryAttempts,
          retryBaseMs: options.retryBaseMs ?? 1_000,
          fetch: options.fetch,
        });
      };

      const findLiveByName = async (
        client: Ring0Client,
        sandboxName: string,
        signal?: AbortSignal,
      ): Promise<Sandbox[]> => {
        const all = await client.listSandboxes(signal);
        return sortOldestFirst(all.filter((s) => s.name === sandboxName && isLiveState(s.state)));
      };

      const ensureWorkspaceRoot = async (
        client: Ring0Client,
        sandboxId: string,
        signal?: AbortSignal,
      ): Promise<void> => {
        const result = await client.exec(
          sandboxId,
          { cmd: `mkdir -p -- ${shellQuote(workspaceRoot)}`, timeout_secs: 30 },
          signal,
        );
        if (result.exit_code !== 0) {
          throw new Error(
            `Failed to create workspace root "${workspaceRoot}" in ring0 sandbox: ${result.stderr || result.stdout}`,
          );
        }
      };

      return {
        toolSessions: true,

        async prepare(ctx) {
          if (ctx.isEmpty) return { snapshotId: null };
          const client = getClient(options.retryAttempts ?? 10);
          const templateLabel = `${templatePrefix}${ctx
            .templateKey({ size: defaultSize, workspaceRoot, version: 1 })
            .slice(0, 32)}`;

          const [existingSnapshots, existingSandboxes] = await Promise.all([
            client.listSnapshots(),
            client.listSandboxes(),
          ]);
          const backingIds = new Set(existingSandboxes.map((s) => s.id));
          const usable = existingSnapshots.filter(
            (s) => s.label === templateLabel && backingIds.has(s.sandbox_id),
          );
          const cached = usable.find((s) => s.uploaded_to_r2) ?? usable[0];
          if (cached) {
            ctx.log("reusing prepared sandbox template");
            return { snapshotId: cached.snapshot_id };
          }

          ctx.log(`creating template microVM "${templateLabel}" (${defaultSize})`);
          const builder = await client.createSandbox({
            name: templateLabel,
            size: defaultSize,
            idle_hibernate_secs: 0,
            hard_ttl_secs: 1800,
            env_vars: { HOME: "/root", ...agentEnv },
            network_policy: OPEN_POLICY,
          });

          try {
            await ensureWorkspaceRoot(client, builder.id);
            const connection = createConnection(client, builder.id, templateLabel, workspaceRoot, commandTimeoutSecs);
            await ctx.populate(connection);
            await client.exec(builder.id, { cmd: "sync", timeout_secs: 30 });
            ctx.log(`snapshotting template "${templateLabel}"`);
            const snapshot = await client.createSnapshot(builder.id, {
              label: templateLabel,
              upload_to_r2: archiveTemplateSnapshots,
            });
            await client.stopSandbox(builder.id, { take_final_snapshot: false });
            return { snapshotId: snapshot.snapshot_id };
          } catch (error) {
            await client.destroySandbox(builder.id).catch((cleanupError: unknown) => {
              ctx.log(`could not destroy failed template microVM ${builder.id}: ${String(cleanupError)}`);
            });
            throw error;
          }
        },

        async start(ctx, openOptions, rawArtifact) {
          const artifact = parseArtifact(rawArtifact);
          const client = getClient();
          const sandboxName = ring0SessionName(ctx.session.id, namePrefix);

          const finalizeStarted = async (target: Sandbox) => {
            const awake = await ensureAwake(client, target);
            if (!artifact.snapshotId) {
              await ensureWorkspaceRoot(client, awake.id);
            }
            return {
              connection: createConnection(client, awake.id, sandboxName, workspaceRoot, commandTimeoutSecs),
              state: { version: 1 as const, sandboxId: awake.id, sandboxName },
            };
          };

          const existing = await findLiveByName(client, sandboxName);
          const firstExisting = existing[0];
          if (firstExisting) {
            return await finalizeStarted(firstExisting);
          }

          const mergedEnv: Record<string, string> = {
            HOME: "/root",
            ...agentEnv,
            ...options.env,
            ...openOptions?.env,
          };
          const policy = resolveNetworkPolicy(openOptions?.networkPolicy ?? options.networkPolicy);

          let created: Sandbox;
          try {
            created = await client.createSandbox({
              name: sandboxName,
              size: openOptions?.size ?? defaultSize,
              from_snapshot: artifact.snapshotId ?? undefined,
              idle_hibernate_secs: openOptions?.idleHibernateSecs ?? defaultIdleHibernateSecs,
              hard_ttl_secs: openOptions?.hardTtlSecs ?? defaultHardTtlSecs,
              env_vars: mergedEnv,
              network_policy: policy,
            });
          } catch (error) {
            if (artifact.snapshotId && isSnapshotMissingError(error)) {
              throw new TemplateMissingCtor({
                providerName: "ring0",
                reason: error instanceof Error ? error.message : String(error),
                templateKey: artifact.snapshotId,
              });
            }
            if (error instanceof Ring0Error && error.status === 409) {
              const raced = (await findLiveByName(client, sandboxName))[0];
              if (raced) {
                return await finalizeStarted(raced);
              }
            }
            throw error;
          }

          let createdDestroyed = false;
          try {
            const concurrent = await findLiveByName(client, sandboxName);
            const winner = concurrent[0];
            if (winner && winner.id !== created.id) {
              createdDestroyed = true;
              await client.destroySandbox(created.id).catch(() => {});
              return await finalizeStarted(winner);
            }

            return await finalizeStarted(created);
          } catch (error) {
            if (!createdDestroyed) {
              await client.destroySandbox(created.id).catch(() => {});
            }
            throw error;
          }
        },

        async resume(_ctx, _rawArtifact, rawState) {
          const state = parseSessionState(rawState);
          if (!state) {
            throw new SessionGoneCtor("Ring0 sandbox session state is invalid.");
          }
          const client = getClient();
          let record: Sandbox;
          try {
            record = await client.getSandbox(state.sandboxId);
          } catch (error) {
            if (isNotFoundError(error)) {
              throw new SessionGoneCtor(`Ring0 sandbox "${state.sandboxId}" no longer exists.`);
            }
            throw error;
          }
          if (!isLiveState(record.state)) {
            throw new SessionGoneCtor(`Ring0 sandbox "${state.sandboxId}" is ${record.state} and cannot resume.`);
          }
          try {
            await ensureAwake(client, record);
          } catch (error) {
            if (isNotFoundError(error) || isSnapshotMissingError(error)) {
              throw new SessionGoneCtor(
                `Ring0 sandbox "${state.sandboxId}" could not wake: ${error instanceof Error ? error.message : String(error)}`,
              );
            }
            throw error;
          }
          return createConnection(client, state.sandboxId, state.sandboxName, workspaceRoot, commandTimeoutSecs);
        },

        async onSessionIdle(ctx, rawState, { signal }) {
          const client = getClient();
          const state = parseSessionState(rawState);
          const sandboxName = state?.sandboxName ?? ring0SessionName(ctx.session.id, namePrefix);

          let target: Sandbox | undefined;
          if (state) {
            try {
              target = await client.getSandbox(state.sandboxId, signal);
            } catch (error) {
              if (!isNotFoundError(error)) throw error;
            }
          } else {
            target = (await findLiveByName(client, sandboxName, signal))[0];
          }

          if (target?.state !== "running") return;
          try {
            await client.hibernateSandbox(target.id, {}, signal);
          } catch (error) {
            if (!isAlreadyHibernatedOrStopped(error)) throw error;
          }
        },

        async onSessionEnd(ctx, rawState, { signal }) {
          const client = getClient();
          const state = parseSessionState(rawState);
          const sandboxName = state?.sandboxName ?? ring0SessionName(ctx.session.id, namePrefix);
          const ids = new Set<string>();
          if (state?.sandboxId) ids.add(state.sandboxId);
          const listed = await client.listSandboxes(signal).catch(() => [] as Sandbox[]);
          for (const sandbox of listed) {
            if (sandbox.name === sandboxName) ids.add(sandbox.id);
          }
          for (const id of ids) {
            try {
              await client.destroySandbox(id, signal);
            } catch (error) {
              if (!isNotFoundError(error)) throw error;
            }
          }
        },
      };
    },
  };
}

/**
 * Bind ring0 directly to Eve's `defineSandboxProvider` module:
 *
 * ```ts
 * import * as eveProvider from "eve/sandbox/provider";
 * import { createRing0SandboxProvider } from "@ring0/eve-adapter";
 * export const Ring0Sandbox = createRing0SandboxProvider(eveProvider);
 * ```
 */
export function createRing0SandboxProvider<Provider>(
  eve: EveProviderErrorFactories & {
    readonly defineSandboxProvider: (definition: Ring0SandboxProviderDefinition) => Provider;
  },
): BoundRing0SandboxProvider<Provider> {
  return eve.defineSandboxProvider(createRing0SandboxDefinition(eve)) as BoundRing0SandboxProvider<Provider>;
}
