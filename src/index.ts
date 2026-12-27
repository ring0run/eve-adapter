/**
 * @ring0/eve-adapter: Drop-in Vercel Eve sandbox provider adapter for ring0.run.
 *
 * Plugs into Eve's `agent/sandbox.ts` (`getSandbox()`):
 *  - Translates Eve's `networkPolicy.transformHeaders` and `forwardURL` + `attachOIDCToken`
 *    directly into ring0.run's host-enforced Safe YOLO `network_policy`.
 *  - Supports durable filesystem-first hibernation (`hibernate()` / `wake()` / automatic
 *    Wake-on-HTTP via `previewUrl(port)` / sub-second live RAM+disk `fork()`).
 */

import {
  Ring0Client,
  type ApprovalRule,
  type BudgetRule,
  type CreateSnapshotRequest,
  type CredentialRule,
  type ForkMode,
  type HibernateResponse,
  type InboundMode,
  type NetworkPolicy,
  type OutboundMode,
  type ReadFileOptions,
  type ReadFileResponse,
  type Sandbox,
  type SandboxSize,
  type SnapshotRecord,
  type StopResponse,
  type UpdateNetworkPolicyResponse,
  type WakeReason,
  type WakeResponse,
  type WriteFileOptions,
  type WriteFileResponse,
} from "@ring0/sdk";
import { buildEnvExportsPrefix } from "./eve-provider.js";

export interface EveHeaderTransformValue {
  secretRef?: string;
  secret_ref?: string;
  value?: string;
  template?: string;
  placeholder?: string;
  methods?: string[];
  pathPrefix?: string;
  path_prefix?: string;
  headerName?: string;
  header_name?: string;
  forwardURL?: string;
  forward_url?: string;
  attachOIDCToken?: boolean;
  attach_oidc_token?: boolean;
}

export interface EveNetworkMatcher {
  exact?: string;
  startsWith?: string;
  regex?: string;
}

export interface EveMatchFilter {
  methods?: string[];
  method?: readonly string[];
  pathPrefix?: string;
  path?: EveNetworkMatcher;
  headers?: readonly { key?: EveNetworkMatcher; value?: EveNetworkMatcher }[];
  queryString?: readonly { key?: EveNetworkMatcher; value?: EveNetworkMatcher }[];
}

export interface EveTransformRule {
  domain: string;
  headerName?: string;
  header_name?: string;
  headers?: Record<string, string | EveHeaderTransformValue>;
  placeholder?: string;
  secretRef?: string;
  secret_ref?: string;
  value?: string;
  methods?: string[];
  pathPrefix?: string;
  path_prefix?: string;
  match?: EveMatchFilter;
  forwardURL?: string;
  forward_url?: string;
  attachOIDCToken?: boolean;
  attach_oidc_token?: boolean;
}

export interface EveForwardRule {
  domain: string;
  forwardURL?: string;
  forward_url?: string;
  attachOIDCToken?: boolean;
  attach_oidc_token?: boolean;
  methods?: string[];
  pathPrefix?: string;
  path_prefix?: string;
  match?: EveMatchFilter;
  headerName?: string;
  header_name?: string;
  placeholder?: string;
  secretRef?: string;
  secret_ref?: string;
}

export interface EveAllowTransformEntry {
  headers?: Readonly<Record<string, string | EveHeaderTransformValue>>;
  methods?: readonly string[];
  pathPrefix?: string;
  path_prefix?: string;
  placeholder?: string;
  forwardURL?: string;
  forward_url?: string;
  attachOIDCToken?: boolean;
  attach_oidc_token?: boolean;
}

export interface EveAllowDomainRule {
  transform?: readonly EveAllowTransformEntry[];
  transformHeaders?: Readonly<Record<string, string | EveHeaderTransformValue>>;
  headers?: Readonly<Record<string, string | EveHeaderTransformValue>>;
  methods?: readonly string[];
  pathPrefix?: string;
  path_prefix?: string;
  match?: EveMatchFilter;
  headerName?: string;
  header_name?: string;
  placeholder?: string;
  secretRef?: string;
  secret_ref?: string;
  forwardURL?: string;
  forward_url?: string;
  attachOIDCToken?: boolean;
  attach_oidc_token?: boolean;
}

export interface EveBudgetInput extends Partial<BudgetRule> {
  id: string;
  domain: string;
  maxRequests?: number;
  windowSecs?: number;
  pathPrefix?: string;
}

export interface EveApprovalInput extends Partial<ApprovalRule> {
  id: string;
  domain: string;
  webhookUrl?: string;
  timeoutSecs?: number;
  pathPrefix?: string;
}

export interface EveCredentialInput {
  domain: string;
  methods?: string[];
  path_prefix?: string;
  pathPrefix?: string;
  header_name?: string;
  headerName?: string;
  placeholder?: string;
  secret_ref?: string;
  secretRef?: string;
  forward_url?: string;
  forwardURL?: string;
  attach_oidc_token?: boolean;
  attachOIDCToken?: boolean;
}

export interface EveNetworkPolicyObject {
  mode?: "allow-all" | "deny-all" | "custom" | "open" | "deny" | "allow";
  outbound?: "allow-all" | "deny-all" | "custom" | "open" | "deny" | "allow";
  inbound?: InboundMode;
  allow?: readonly string[] | Record<string, EveAllowDomainRule | readonly EveAllowDomainRule[]>;
  subnets?: {
    allow?: readonly string[];
    deny?: readonly string[];
  };
  allowDomains?: string[];
  allow_domains?: string[];
  transformHeaders?:
    | EveTransformRule[]
    | Record<
        string,
        Record<string, string | EveHeaderTransformValue> | Omit<EveTransformRule, "domain">
      >;
  transform_headers?:
    | EveTransformRule[]
    | Record<
        string,
        Record<string, string | EveHeaderTransformValue> | Omit<EveTransformRule, "domain">
      >;
  forward?: EveForwardRule[];
  forwardRules?: EveForwardRule[];
  credentials?: EveCredentialInput[];
  methods?: string[];
  pathPrefix?: string;
  path_prefix?: string;
  forwardURL?: string;
  forward_url?: string;
  attachOIDCToken?: boolean;
  attach_oidc_token?: boolean;
  budgets?: EveBudgetInput[];
  approvals?: EveApprovalInput[];
}

export type EveNetworkPolicy = "allow-all" | "deny-all" | "open" | "deny" | EveNetworkPolicyObject;

export interface EveCommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
  truncated: boolean;
  output(): string;
}

export interface EveCommandOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeoutSecs?: number;
  timeout_secs?: number;
  stdin?: string;
}

export interface EveCommandSpec extends EveCommandOptions {
  cmd: string;
  args?: string[];
}

export interface EveForkOptions {
  name?: string;
  mode?: ForkMode;
  networkPolicy?: EveNetworkPolicy;
  network_policy?: NetworkPolicy;
}

export interface EveHibernateOptions {
  archive?: boolean;
  upload_to_r2?: boolean;
}

export interface EveSnapshotOptions extends CreateSnapshotRequest {
  archive?: boolean;
}

export interface EveStopOptions {
  takeFinalSnapshot?: boolean;
  take_final_snapshot?: boolean;
}

export interface EveGetSandboxOptions {
  client?: Ring0Client;
  apiUrl?: string;
  edgeUrl?: string;
  apiKey?: string;
  sandboxId?: string;
  reuseByName?: boolean;
  wakeIfHibernated?: boolean;
  name?: string;
  size?: SandboxSize;
  region?: string;
  nestedKvm?: boolean;
  nested_kvm?: boolean;
  fromSnapshot?: string;
  from_snapshot?: string;
  idleHibernateSecs?: number;
  idle_hibernate_secs?: number;
  hardTtlSecs?: number;
  hard_ttl_secs?: number;
  env?: Record<string, string>;
  env_vars?: Record<string, string>;
  sshAuthorizedKeys?: string[];
  ssh_authorized_keys?: string[];
  networkPolicy?: EveNetworkPolicy;
  network_policy?: NetworkPolicy;
}

export interface Ring0EveProviderConfig {
  client?: Ring0Client;
  apiUrl?: string;
  edgeUrl?: string;
  apiKey?: string;
  defaultSize?: SandboxSize;
  defaultRegion?: string;
  defaultIdleHibernateSecs?: number;
  defaultHardTtlSecs?: number;
  defaultNetworkPolicy?: EveNetworkPolicy;
}

export interface Ring0EveProvider {
  readonly client: Ring0Client;
  getSandbox(options?: EveGetSandboxOptions): Promise<Ring0EveSandbox>;
  translateEveNetworkPolicy: typeof translateEveNetworkPolicy;
}

interface HeaderDefaults {
  methods?: string[];
  pathPrefix?: string;
  placeholder?: string;
  defaultEmptyPlaceholder?: boolean;
  forwardURL?: string;
  attachOIDCToken?: boolean;
}

export interface TranslateEveNetworkPolicyOptions {
  /** Reject Eve policy clauses ring0 cannot enforce (such as subnets or regex/header matchers). */
  strict?: boolean;
}

function sanitizeTokenSegment(str: string): string {
  return String(str)
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function defaultPlaceholder(domain: string, headerName: string): string {
  return `RING0_EVE_PLACEHOLDER_${sanitizeTokenSegment(domain)}_${sanitizeTokenSegment(headerName)}`;
}

function shellQuote(arg: string): string {
  return `'${String(arg).replace(/'/g, `'\\''`)}'`;
}

function normalizeOutboundMode(mode: string | undefined, hasAllowSignals: boolean): OutboundMode {
  if (mode === undefined || mode === "") return hasAllowSignals ? "allow" : "open";
  if (mode === "allow-all" || mode === "open") return "open";
  if (mode === "deny-all" || mode === "deny") return "deny";
  if (mode === "custom" || mode === "allow") return "allow";
  if (mode === "learn") return "learn" as OutboundMode;
  throw new Error(`Unsupported ring0 networkPolicy outbound mode: "${mode}"`);
}

function extractMatchFilter(
  match: EveMatchFilter | undefined,
  strict: boolean,
): { methods: string[]; pathPrefix: string } {
  if (!match) return { methods: [], pathPrefix: "" };
  if (strict && match.headers && match.headers.length > 0) {
    throw new Error("ring0 networkPolicy does not support match.headers filters");
  }
  if (strict && match.queryString && match.queryString.length > 0) {
    throw new Error("ring0 networkPolicy does not support match.queryString filters");
  }
  let pathPrefix = match.pathPrefix ?? "";
  if (match.path) {
    if (typeof match.path.startsWith === "string") {
      pathPrefix = match.path.startsWith;
    } else if (strict) {
      throw new Error("ring0 networkPolicy supports match.path.startsWith only");
    }
  }
  const methods = [...(match.methods ?? match.method ?? [])];
  return { methods, pathPrefix };
}

function pushHeaderEntries(
  credentials: CredentialRule[],
  domain: string,
  headersObj: Record<string, string | EveHeaderTransformValue | undefined>,
  defaults: HeaderDefaults = {},
): void {
  const fallbackPlaceholder = (headerName: string) =>
    defaults.defaultEmptyPlaceholder ? "" : defaultPlaceholder(domain, headerName);
  for (const [headerName, spec] of Object.entries(headersObj)) {
    if (spec == null) continue;
    if (typeof spec === "string") {
      credentials.push({
        domain,
        methods: defaults.methods ?? [],
        path_prefix: defaults.pathPrefix ?? "",
        header_name: headerName,
        placeholder: defaults.placeholder ?? fallbackPlaceholder(headerName),
        secret_ref: spec,
        forward_url: defaults.forwardURL ?? "",
        attach_oidc_token: Boolean(defaults.attachOIDCToken ?? false),
      });
    } else if (typeof spec === "object") {
      const secretRef = spec.secretRef ?? spec.secret_ref ?? spec.value ?? spec.template ?? "";
      credentials.push({
        domain,
        methods: spec.methods ?? defaults.methods ?? [],
        path_prefix: spec.pathPrefix ?? spec.path_prefix ?? defaults.pathPrefix ?? "",
        header_name: spec.headerName ?? spec.header_name ?? headerName,
        placeholder:
          spec.placeholder ?? defaults.placeholder ?? fallbackPlaceholder(headerName),
        secret_ref: secretRef,
        forward_url: spec.forwardURL ?? spec.forward_url ?? defaults.forwardURL ?? "",
        attach_oidc_token: Boolean(
          spec.attachOIDCToken ?? spec.attach_oidc_token ?? defaults.attachOIDCToken ?? false,
        ),
      });
    }
  }
}

/**
 * Translate a Vercel Eve / Vercel Sandbox `networkPolicy` into a ring0.run Safe YOLO `NetworkPolicy`.
 *
 * Supports:
 *  - Shorthand strings: `"allow-all"`, `"deny-all"`, `"open"`, `"deny"`
 *  - `networkPolicy.transformHeaders` (domain map OR array of header transform rules)
 *  - `networkPolicy.allow` (Vercel Sandbox domain -> rule[] map OR string[] allowlist)
 *  - `networkPolicy.forward` / `forwardRules` / top-level `forwardURL` + `attachOIDCToken`
 *  - Safe YOLO extensions: `budgets` and `approvals`
 */
export function translateEveNetworkPolicy(
  evePolicy: EveNetworkPolicy | null | undefined,
  options: TranslateEveNetworkPolicyOptions = {},
): NetworkPolicy | undefined {
  if (evePolicy == null) {
    return undefined;
  }

  if (typeof evePolicy === "string") {
    return {
      outbound: normalizeOutboundMode(evePolicy, false),
      inbound: "ring0-only",
      allow_domains: [],
      credentials: [],
      budgets: [],
      approvals: [],
    };
  }

  const strict = options.strict ?? true;
  if (
    strict &&
    evePolicy.subnets &&
    ((evePolicy.subnets.allow?.length ?? 0) > 0 || (evePolicy.subnets.deny?.length ?? 0) > 0)
  ) {
    throw new Error("ring0 networkPolicy does not support subnet CIDR rules");
  }

  const allowDomainsSet = new Set<string>();
  const credentials: CredentialRule[] = [];
  let wildcardOpen = false;

  const topForwardURL = evePolicy.forwardURL ?? evePolicy.forward_url ?? "";
  const topAttachOIDC = Boolean(
    evePolicy.attachOIDCToken ?? evePolicy.attach_oidc_token ?? false,
  );

  // 1. Collect explicit allowlisted domains
  const rawAllowDomains = evePolicy.allowDomains ?? evePolicy.allow_domains ?? [];
  for (const d of rawAllowDomains) {
    if (typeof d === "string" && d.trim()) {
      const trimmed = d.trim();
      if (trimmed === "*") wildcardOpen = true;
      else allowDomainsSet.add(trimmed);
    }
  }

  // 2. Translate `allow` (either string[] or `{ [domain]: DomainRule[] }`)
  if (Array.isArray(evePolicy.allow)) {
    for (const d of evePolicy.allow) {
      if (typeof d === "string" && d.trim()) {
        const trimmed = d.trim();
        if (trimmed === "*") wildcardOpen = true;
        else allowDomainsSet.add(trimmed);
      }
    }
  } else if (evePolicy.allow && typeof evePolicy.allow === "object") {
    for (const [rawDomain, rules] of Object.entries(evePolicy.allow)) {
      const domain = rawDomain.trim();
      if (!domain) continue;
      const list = Array.isArray(rules) ? rules : [rules];
      if (domain === "*") {
        if (list.length === 0) {
          wildcardOpen = true;
          continue;
        }
        if (strict) {
          throw new Error("ring0 networkPolicy does not support transform or forward rules on wildcard '*'");
        }
        wildcardOpen = true;
        continue;
      }
      allowDomainsSet.add(domain);
      for (const rule of list) {
        if (!rule || typeof rule !== "object") continue;
        const ruleForwardURL = rule.forwardURL ?? rule.forward_url ?? topForwardURL;
        const ruleAttachOIDC = Boolean(
          rule.attachOIDCToken ?? rule.attach_oidc_token ?? topAttachOIDC,
        );
        const extracted = extractMatchFilter(rule.match, strict);
        const ruleMethods = rule.methods ?? extracted.methods;
        const rulePathPrefix =
          rule.pathPrefix ?? rule.path_prefix ?? extracted.pathPrefix;

        const ruleSecretRef = rule.secretRef ?? rule.secret_ref ?? "";
        const ruleHeaderName = rule.headerName ?? rule.header_name;
        const transforms: EveAllowTransformEntry[] = Array.isArray(rule.transform)
          ? rule.transform
          : rule.transformHeaders
            ? [{ headers: rule.transformHeaders }]
            : rule.headers
              ? [{ headers: rule.headers }]
              : [];

        const beforeRuleCount = credentials.length;
        if (transforms.length > 0) {
          for (const tr of transforms) {
            const trMethods = tr?.methods ?? ruleMethods;
            const trPathPrefix = tr?.pathPrefix ?? tr?.path_prefix ?? rulePathPrefix;
            const trForwardURL = tr?.forwardURL ?? tr?.forward_url ?? ruleForwardURL;
            const trAttachOIDC = Boolean(
              tr?.attachOIDCToken ?? tr?.attach_oidc_token ?? ruleAttachOIDC,
            );
            const beforeTransformCount = credentials.length;
            if (tr?.headers && typeof tr.headers === "object") {
              pushHeaderEntries(credentials, domain, tr.headers, {
                methods: [...trMethods],
                pathPrefix: trPathPrefix,
                placeholder: tr.placeholder,
                defaultEmptyPlaceholder: true,
                forwardURL: trForwardURL,
                attachOIDCToken: trAttachOIDC,
              });
            }
            if (credentials.length === beforeTransformCount && trForwardURL) {
              credentials.push({
                domain,
                methods: [...trMethods],
                path_prefix: trPathPrefix,
                header_name: ruleHeaderName ?? "x-ring0-forward",
                placeholder: tr?.placeholder ?? rule.placeholder ?? "",
                secret_ref: ruleSecretRef,
                forward_url: trForwardURL,
                attach_oidc_token: trAttachOIDC,
              });
            }
          }
        } else if (ruleForwardURL) {
          credentials.push({
            domain,
            methods: [...ruleMethods],
            path_prefix: rulePathPrefix,
            header_name: ruleHeaderName ?? "x-ring0-forward",
            placeholder: rule.placeholder ?? "",
            secret_ref: ruleSecretRef,
            forward_url: ruleForwardURL,
            attach_oidc_token: ruleAttachOIDC,
          });
        } else if (ruleSecretRef) {
          const resolvedHeaderName = ruleHeaderName ?? "Authorization";
          credentials.push({
            domain,
            methods: [...ruleMethods],
            path_prefix: rulePathPrefix,
            header_name: resolvedHeaderName,
            placeholder: rule.placeholder ?? defaultPlaceholder(domain, resolvedHeaderName),
            secret_ref: ruleSecretRef,
            forward_url: "",
            attach_oidc_token: ruleAttachOIDC,
          });
        }

        const hadEnforcementDirective =
          Boolean(ruleForwardURL || ruleSecretRef || ruleAttachOIDC || ruleHeaderName) ||
          transforms.some((tr) =>
            Boolean(
              tr?.forwardURL ||
                tr?.forward_url ||
                tr?.attachOIDCToken ||
                tr?.attach_oidc_token,
            ),
          );
        if (strict && hadEnforcementDirective && credentials.length === beforeRuleCount) {
          throw new Error(
            `ring0 networkPolicy allow rule for "${domain}" specifies forwarding, OIDC, or secret injection directives that produced no credential rule`,
          );
        }
      }
    }
  }

  // 3. Translate `transformHeaders` (array form or domain-map form)
  const rawTransforms = evePolicy.transformHeaders ?? evePolicy.transform_headers;
  if (Array.isArray(rawTransforms)) {
    for (const item of rawTransforms) {
      if (!item || typeof item !== "object" || !item.domain) continue;
      const domain = String(item.domain).trim();
      allowDomainsSet.add(domain);
      const itemForward = item.forwardURL ?? item.forward_url ?? topForwardURL;
      const itemOidc = Boolean(
        item.attachOIDCToken ?? item.attach_oidc_token ?? topAttachOIDC,
      );
      const itemExtracted = extractMatchFilter(item.match, strict);
      const itemMethods = item.methods ?? itemExtracted.methods;
      const itemPathPrefix =
        item.pathPrefix ?? item.path_prefix ?? itemExtracted.pathPrefix;

      if (item.headers && typeof item.headers === "object") {
        pushHeaderEntries(credentials, domain, item.headers, {
          methods: itemMethods,
          pathPrefix: itemPathPrefix,
          placeholder: item.placeholder,
          forwardURL: itemForward,
          attachOIDCToken: itemOidc,
        });
      } else {
        const headerName = item.headerName ?? item.header_name ?? "Authorization";
        const secretRef = item.secretRef ?? item.secret_ref ?? item.value ?? "";
        credentials.push({
          domain,
          methods: itemMethods,
          path_prefix: itemPathPrefix,
          header_name: headerName,
          placeholder: item.placeholder ?? defaultPlaceholder(domain, headerName),
          secret_ref: secretRef,
          forward_url: itemForward,
          attach_oidc_token: itemOidc,
        });
      }
    }
  } else if (rawTransforms && typeof rawTransforms === "object") {
    for (const [domain, rawEntry] of Object.entries(rawTransforms)) {
      if (!rawEntry || typeof rawEntry !== "object") continue;
      allowDomainsSet.add(domain);
      const entry = rawEntry as Omit<EveTransformRule, "domain">;
      const isRichConfig =
        ("headers" in entry && typeof entry.headers === "object") ||
        "forwardURL" in entry ||
        "forward_url" in entry;

      if (isRichConfig) {
        const entryForward = entry.forwardURL ?? entry.forward_url ?? topForwardURL;
        const entryOidc = Boolean(
          entry.attachOIDCToken ?? entry.attach_oidc_token ?? topAttachOIDC,
        );
        const entryExtracted = extractMatchFilter(entry.match, strict);
        const entryMethods = entry.methods ?? entryExtracted.methods;
        const entryPathPrefix =
          entry.pathPrefix ?? entry.path_prefix ?? entryExtracted.pathPrefix;

        const beforeEntryCount = credentials.length;
        if (entry.headers && typeof entry.headers === "object") {
          pushHeaderEntries(credentials, domain, entry.headers, {
            methods: entryMethods,
            pathPrefix: entryPathPrefix,
            placeholder: entry.placeholder,
            forwardURL: entryForward,
            attachOIDCToken: entryOidc,
          });
        }
        if (credentials.length === beforeEntryCount && entryForward) {
          credentials.push({
            domain,
            methods: entryMethods,
            path_prefix: entryPathPrefix,
            header_name: entry.headerName ?? entry.header_name ?? "x-ring0-forward",
            placeholder: entry.placeholder ?? "",
            secret_ref: entry.secretRef ?? entry.secret_ref ?? "",
            forward_url: entryForward,
            attach_oidc_token: entryOidc,
          });
        }
      } else {
        pushHeaderEntries(
          credentials,
          domain,
          rawEntry as Record<string, string | EveHeaderTransformValue>,
          {
            forwardURL: topForwardURL,
            attachOIDCToken: topAttachOIDC,
          },
        );
      }
    }
  }

  // 4. Translate explicit `forward` / `forwardRules` entries
  const rawForwards = evePolicy.forward ?? evePolicy.forwardRules ?? [];
  if (Array.isArray(rawForwards)) {
    for (const fwd of rawForwards) {
      if (!fwd || typeof fwd !== "object" || !fwd.domain) continue;
      const domain = String(fwd.domain).trim();
      allowDomainsSet.add(domain);
      const fwdExtracted = extractMatchFilter(fwd.match, strict);
      credentials.push({
        domain,
        methods: fwd.methods ?? fwdExtracted.methods,
        path_prefix: fwd.pathPrefix ?? fwd.path_prefix ?? fwdExtracted.pathPrefix,
        header_name: fwd.headerName ?? fwd.header_name ?? "x-ring0-forward",
        placeholder: fwd.placeholder ?? "",
        secret_ref: fwd.secretRef ?? fwd.secret_ref ?? "",
        forward_url: fwd.forwardURL ?? fwd.forward_url ?? topForwardURL,
        attach_oidc_token: Boolean(
          fwd.attachOIDCToken ?? fwd.attach_oidc_token ?? topAttachOIDC,
        ),
      });
    }
  }

  // 5. Pass through native ring0 `credentials` if provided
  if (Array.isArray(evePolicy.credentials)) {
    for (const c of evePolicy.credentials) {
      if (!c || !c.domain) continue;
      allowDomainsSet.add(c.domain);
      const headerName = c.header_name ?? c.headerName ?? "Authorization";
      credentials.push({
        domain: c.domain,
        methods: c.methods ?? [],
        path_prefix: c.path_prefix ?? c.pathPrefix ?? "",
        header_name: headerName,
        placeholder: c.placeholder ?? defaultPlaceholder(c.domain, headerName),
        secret_ref: c.secret_ref ?? c.secretRef ?? "",
        forward_url: c.forward_url ?? c.forwardURL ?? topForwardURL,
        attach_oidc_token: Boolean(
          c.attach_oidc_token ?? c.attachOIDCToken ?? topAttachOIDC,
        ),
      });
    }
  }

  // 6. If top-level `forwardURL` was given without any domain credential rules yet, apply to allow_domains
  if (topForwardURL && credentials.length === 0) {
    const targets = allowDomainsSet.size > 0 ? Array.from(allowDomainsSet) : ["*"];
    for (const domain of targets) {
      credentials.push({
        domain,
        methods: evePolicy.methods ?? [],
        path_prefix: evePolicy.pathPrefix ?? evePolicy.path_prefix ?? "",
        header_name: "x-ring0-forward",
        placeholder: "",
        secret_ref: "",
        forward_url: topForwardURL,
        attach_oidc_token: topAttachOIDC,
      });
    }
  }

  // 7. Normalize optional Safe YOLO budgets and human approval gates
  const budgets: BudgetRule[] = Array.isArray(evePolicy.budgets)
    ? evePolicy.budgets.map((b) => ({
        id: b.id,
        domain: b.domain,
        methods: b.methods ?? [],
        path_prefix: b.path_prefix ?? b.pathPrefix ?? "",
        max_requests: b.max_requests ?? b.maxRequests ?? 0,
        window_secs: b.window_secs ?? b.windowSecs ?? 60,
      }))
    : [];

  const approvals: ApprovalRule[] = Array.isArray(evePolicy.approvals)
    ? evePolicy.approvals.map((a) => ({
        id: a.id,
        domain: a.domain,
        methods: a.methods ?? [],
        path_prefix: a.path_prefix ?? a.pathPrefix ?? "",
        webhook_url: a.webhook_url ?? a.webhookUrl ?? "",
        timeout_secs: a.timeout_secs ?? a.timeoutSecs ?? 300,
      }))
    : [];

  const hasExplicitAllowDomains =
    evePolicy.allowDomains !== undefined || evePolicy.allow_domains !== undefined;
  const hasAllowSignals =
    hasExplicitAllowDomains ||
    allowDomainsSet.size > 0 ||
    credentials.length > 0 ||
    Boolean(evePolicy.allow);
  const explicitMode = evePolicy.outbound ?? evePolicy.mode;
  const outbound =
    wildcardOpen && !explicitMode
      ? "open"
      : normalizeOutboundMode(explicitMode, hasAllowSignals);
  const inbound: InboundMode = evePolicy.inbound === "open" ? "open" : "ring0-only";

  return {
    outbound,
    inbound,
    allow_domains: outbound === "open" ? [] : Array.from(allowDomainsSet),
    credentials,
    budgets,
    approvals,
  };
}

/**
 * Ergonomic sandbox handle compatible with Vercel Eve's `agent/sandbox.ts` (`ctx.getSandbox()`).
 */
export class Ring0EveSandbox {
  readonly client: Ring0Client;
  readonly id: string;
  readonly sandboxId: string;
  info: Sandbox;

  constructor(client: Ring0Client, sandbox: Sandbox) {
    this.client = client;
    this.info = sandbox;
    this.id = sandbox.id;
    this.sandboxId = sandbox.id;
  }

  get state(): Sandbox["state"] {
    return this.info.state;
  }

  get previewBaseUrl(): string {
    return this.info.preview_base_url || `${this.client.edgeUrl}/s/${encodeURIComponent(this.id)}`;
  }

  /**
   * Return the Wake-on-HTTP / WebSocket edge URL for an exposed port.
   * Requests to this URL transparently wake a hibernated sandbox with sub-second RAM+disk restore.
   */
  previewUrl(port: number, subpath = ""): string {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid port: ${port}`);
    }
    const base = this.previewBaseUrl.replace(/\/+$/, "");
    const suffix = subpath ? (subpath.startsWith("/") ? subpath : `/${subpath}`) : "";
    return `${base}/${port}${suffix}`;
  }

  /** Alias matching Vercel Sandbox's `sandbox.domain(port)`. */
  domain(port: number): string {
    return this.previewUrl(port);
  }

  /** Refresh sandbox metadata from the Control Plane API. */
  async refresh(): Promise<Sandbox> {
    this.info = await this.client.getSandbox(this.id);
    return this.info;
  }

  /**
   * Execute a command inside the sandbox (Eve / Vercel Sandbox `runCommand` signature).
   */
  async runCommand(cmd: string, opts?: EveCommandOptions): Promise<EveCommandResult>;
  async runCommand(cmd: string, args: string[], opts?: EveCommandOptions): Promise<EveCommandResult>;
  async runCommand(spec: EveCommandSpec): Promise<EveCommandResult>;
  async runCommand(
    cmdOrSpec: string | EveCommandSpec,
    argsOrOpts?: string[] | EveCommandOptions,
    extraOpts?: EveCommandOptions,
  ): Promise<EveCommandResult> {
    let cmd: string;
    let cwd: string | undefined;
    let env: Record<string, string> | undefined;
    let timeoutSecs: number | undefined;
    let stdin: string | undefined;

    if (typeof cmdOrSpec === "string") {
      if (Array.isArray(argsOrOpts)) {
        cmd = [cmdOrSpec, ...argsOrOpts.map(shellQuote)].join(" ");
        cwd = extraOpts?.cwd;
        env = extraOpts?.env;
        timeoutSecs = extraOpts?.timeoutSecs ?? extraOpts?.timeout_secs;
        stdin = extraOpts?.stdin;
      } else {
        cmd = cmdOrSpec;
        cwd = argsOrOpts?.cwd;
        env = argsOrOpts?.env;
        timeoutSecs = argsOrOpts?.timeoutSecs ?? argsOrOpts?.timeout_secs;
        stdin = argsOrOpts?.stdin;
      }
    } else {
      const spec = cmdOrSpec;
      cmd =
        Array.isArray(spec.args) && spec.args.length > 0
          ? [spec.cmd, ...spec.args.map(shellQuote)].join(" ")
          : spec.cmd;
      cwd = spec.cwd;
      env = spec.env;
      timeoutSecs = spec.timeoutSecs ?? spec.timeout_secs;
      stdin = spec.stdin;
    }

    const execCmd =
      env && Object.keys(env).length > 0 ? `${buildEnvExportsPrefix(env)}${cmd}` : cmd;

    const res = await this.client.exec(this.id, {
      cmd: execCmd,
      cwd,
      env,
      timeout_secs: timeoutSecs,
      stdin,
    });
    return {
      exitCode: res.exit_code,
      stdout: res.stdout,
      stderr: res.stderr,
      durationMs: res.duration_ms,
      truncated: res.truncated,
      output: () => res.stdout,
    };
  }

  /** Direct alias for `runCommand`. */
  async exec(cmd: string | EveCommandSpec, opts?: EveCommandOptions): Promise<EveCommandResult> {
    if (typeof cmd === "string") {
      return this.runCommand(cmd, opts);
    }
    return this.runCommand(cmd);
  }

  /** Read a file from the durable sandbox filesystem. */
  async readFile(
    path: string,
    opts?: { max_bytes?: number; raw?: false },
  ): Promise<ReadFileResponse>;
  async readFile(path: string, opts: { max_bytes?: number; raw: true }): Promise<Uint8Array>;
  async readFile(
    path: string,
    opts?: ReadFileOptions,
  ): Promise<ReadFileResponse | Uint8Array> {
    if (opts?.raw) {
      return this.client.readFile(this.id, path, { max_bytes: opts.max_bytes, raw: true });
    }
    return this.client.readFile(this.id, path, { max_bytes: opts?.max_bytes, raw: false });
  }

  /** Write a single file to the durable sandbox filesystem. */
  async writeFile(
    path: string,
    content: string | Uint8Array | ArrayBuffer,
    opts?: WriteFileOptions,
  ): Promise<WriteFileResponse> {
    return this.client.writeFile(this.id, path, content, opts);
  }

  /** Batch-write files matching Vercel Sandbox's `writeFiles([{ path, content }])`. */
  async writeFiles(
    files: Array<{ path: string; content: string | Uint8Array | ArrayBuffer; mode?: number }>,
  ): Promise<WriteFileResponse[]> {
    const results: WriteFileResponse[] = [];
    for (const file of files) {
      results.push(
        await this.client.writeFile(this.id, file.path, file.content, { mode: file.mode }),
      );
    }
    return results;
  }

  /** Hibernate sandbox to save live RAM and disk state with zero active compute billing. */
  async hibernate(opts: EveHibernateOptions = {}): Promise<HibernateResponse> {
    const res = await this.client.hibernateSandbox(this.id, {
      archive: opts.archive,
      upload_to_r2: opts.upload_to_r2,
    });
    if (res?.sandbox) {
      this.info = res.sandbox;
    }
    return res;
  }

  /** Wake a hibernated sandbox (sub-second live RAM+disk restore). */
  async wake(opts: { reason?: WakeReason } = {}): Promise<WakeResponse> {
    const res = await this.client.wakeSandbox(this.id, { reason: opts.reason });
    if (res?.sandbox) {
      this.info = res.sandbox;
    }
    return res;
  }

  /** Ensure the sandbox is awake before issuing commands. */
  async ensureRunning(): Promise<Ring0EveSandbox> {
    if (this.info.state === "hibernated") {
      await this.wake({ reason: "clean_hibernate" });
    }
    return this;
  }

  /**
   * Fork this sandbox (default: live RAM+disk CoW clone) into an independent `Ring0EveSandbox`.
   * Accepts an optional Eve `networkPolicy` override.
   */
  async fork(opts: EveForkOptions = {}): Promise<Ring0EveSandbox> {
    const translatedPolicy = opts.networkPolicy
      ? translateEveNetworkPolicy(opts.networkPolicy)
      : opts.network_policy;
    const child = await this.client.forkSandbox(this.id, {
      name: opts.name,
      mode: opts.mode ?? "live_ram_and_disk",
      network_policy: translatedPolicy,
    });
    return new Ring0EveSandbox(this.client, child);
  }

  /** Live-update the sandbox's Safe YOLO network policy using an Eve `networkPolicy`. */
  async updateNetworkPolicy(evePolicy: EveNetworkPolicy): Promise<UpdateNetworkPolicyResponse> {
    const translated = translateEveNetworkPolicy(evePolicy);
    if (!translated) {
      throw new Error("networkPolicy is required");
    }
    return this.client.updateNetworkPolicy(this.id, translated);
  }

  /** Create a persistent disk snapshot of the durable workspace. */
  async snapshot(opts: EveSnapshotOptions = {}): Promise<SnapshotRecord> {
    return this.client.createSnapshot(this.id, {
      label: opts.label,
      archive: opts.archive,
      upload_to_r2: opts.upload_to_r2,
    });
  }

  /** Stop the sandbox cleanly. */
  async stop(opts: EveStopOptions = {}): Promise<StopResponse> {
    const res = await this.client.stopSandbox(this.id, {
      take_final_snapshot: opts.takeFinalSnapshot ?? opts.take_final_snapshot,
    });
    if (res?.sandbox) {
      this.info = res.sandbox;
    }
    return res;
  }

  /** Permanently destroy the sandbox. */
  async destroy(): Promise<void> {
    await this.client.destroySandbox(this.id);
  }
}

/**
 * Create a reusable Vercel Eve sandbox provider backed by `ring0.run`.
 * Drop into Eve's `agent/sandbox.ts` to expose `getSandbox()`.
 */
export function createRing0EveProvider(config: Ring0EveProviderConfig = {}): Ring0EveProvider {
  const client =
    config.client ??
    new Ring0Client({
      apiUrl: config.apiUrl,
      edgeUrl: config.edgeUrl,
      apiKey: config.apiKey,
    });

  async function getSandbox(options: EveGetSandboxOptions = {}): Promise<Ring0EveSandbox> {
    const wakeIfHibernated = options.wakeIfHibernated ?? true;

    // 1. Re-attach to an existing durable sandbox by ID
    if (options.sandboxId) {
      const existing = await client.getSandbox(options.sandboxId);
      const handle = new Ring0EveSandbox(client, existing);
      if (wakeIfHibernated && handle.state === "hibernated") {
        await handle.wake({ reason: "clean_hibernate" });
      }
      return handle;
    }

    // 2. Optionally reuse an existing named durable sandbox (e.g. per-thread/per-repo Eve agent)
    if (options.reuseByName && options.name) {
      const all = await client.listSandboxes();
      const match = all.find(
        (s) => s.name === options.name && s.state !== "stopped" && s.state !== "error",
      );
      if (match) {
        const handle = new Ring0EveSandbox(client, match);
        if (wakeIfHibernated && handle.state === "hibernated") {
          await handle.wake({ reason: "clean_hibernate" });
        }
        return handle;
      }
    }

    // 3. Provision a new sandbox with translated Safe YOLO network policy
    const rawPolicy = options.networkPolicy ?? config.defaultNetworkPolicy;
    const translatedPolicy = rawPolicy
      ? translateEveNetworkPolicy(rawPolicy)
      : options.network_policy;

    const created = await client.createSandbox({
      name: options.name,
      size: options.size ?? config.defaultSize ?? "default",
      region: options.region ?? config.defaultRegion,
      nested_kvm: options.nestedKvm ?? options.nested_kvm ?? false,
      from_snapshot: options.fromSnapshot ?? options.from_snapshot,
      idle_hibernate_secs:
        options.idleHibernateSecs ??
        options.idle_hibernate_secs ??
        config.defaultIdleHibernateSecs ??
        0,
      hard_ttl_secs:
        options.hardTtlSecs ?? options.hard_ttl_secs ?? config.defaultHardTtlSecs ?? 86400,
      env_vars: options.env ?? options.env_vars,
      ssh_authorized_keys: options.sshAuthorizedKeys ?? options.ssh_authorized_keys,
      network_policy: translatedPolicy,
    });

    return new Ring0EveSandbox(client, created);
  }

  return {
    client,
    getSandbox,
    translateEveNetworkPolicy,
  };
}

/**
 * Convenience top-level `getSandbox()` for one-line drops into Eve's `agent/sandbox.ts`.
 */
export async function getSandbox(options: EveGetSandboxOptions = {}): Promise<Ring0EveSandbox> {
  const provider = createRing0EveProvider({
    client: options.client,
    apiUrl: options.apiUrl,
    edgeUrl: options.edgeUrl,
    apiKey: options.apiKey,
  });
  return provider.getSandbox(options);
}

export { Ring0Client, Ring0Error } from "@ring0/sdk";
export {
  buildEnvExportsPrefix,
  createRing0SandboxDefinition,
  createRing0SandboxProvider,
  DIRECT_WRITE_LIMIT_BYTES,
  parseRing0SseStream,
  RING0_SESSION_PREFIX,
  RING0_TEMPLATE_PREFIX,
  ring0SessionName,
  type EveProviderErrorFactories,
  type EveSandboxConnection,
  type EveSandboxJson,
  type EveSandboxPrepareContext,
  type EveSandboxProcess,
  type EveSandboxSessionContext,
  type EveSandboxSessionEndOptions,
  type EveSandboxSessionIdleOptions,
  type BoundRing0SandboxProvider,
  type Ring0EveSandboxProvider,
  type Ring0PreparedArtifact,
  type Ring0ProviderPolicyInput,
  type Ring0SandboxEnvironmentOptions,
  type Ring0SandboxExtensions,
  type Ring0SandboxOpenOptions,
  type Ring0SandboxProviderDefinition,
  type Ring0SessionState,
} from "./eve-provider.js";
