# `@ring0/eve-adapter`

Drop-in **Vercel Eve** (`agent/sandbox.ts`) sandbox provider adapter backed by [`ring0.run`](https://ring0.run) bare-metal Linux microVMs. Translates Eve `networkPolicy` rules into host-enforced Safe YOLO egress controls with durable hibernation, Wake-on-HTTP previews, and live forking.

## Using with AI Agents

If you are using an AI coding agent with this repository, point it to [`AGENTS.md`](./AGENTS.md) and the live platform reference rather than relying on static README lists:

- Concise index: [`https://ring0.run/llms.txt`](https://ring0.run/llms.txt)
- Full platform reference: [`https://ring0.run/llms-full.txt`](https://ring0.run/llms-full.txt)
- Interactive docs: [`https://ring0.run/docs`](https://ring0.run/docs)

## Highlights

- **Direct Eve `networkPolicy` translation:** Maps Eve's `transformHeaders`, `allow`, and `forwardURL` + `attachOIDCToken` directly onto `ring0.run`'s host-enforced Safe YOLO egress policy so real secrets stay off the VM.
- **Durable hibernation and Wake-on-HTTP:** `hibernate()` saves live RAM and disk state with zero compute billing while asleep; requests to `sandbox.previewUrl(port)` wake the microVM transparently in under 500 ms with processes and sockets intact.
- **Live sandbox branching:** `sandbox.fork()` clones a running sandbox's RAM and disk into an independent microVM for parallel agent worktrees.

## Installation

```bash
npm install @ring0/eve-adapter
```

## Quick Start (`agent/sandbox.ts`)

Only `RING0_API_KEY` is required (`https://api.ring0.run` and `https://on.ring0.run` are used by default):

```ts
import { createRing0EveProvider } from "@ring0/eve-adapter";

const provider = createRing0EveProvider({
  apiKey: process.env.RING0_API_KEY,
  defaultSize: "default",
  defaultIdleHibernateSecs: 300,
});

export async function getSandbox(threadId: string) {
  return provider.getSandbox({
    name: `eve-${threadId}`,
    reuseByName: true,
    networkPolicy: {
      outbound: "allow",
      transformHeaders: {
        "api.anthropic.com": {
          headers: { "x-api-key": "secret:ANTHROPIC_API_KEY" },
          methods: ["POST"],
          pathPrefix: "/v1/",
        },
        "internal.acme.com": {
          forwardURL: "https://gateway.acme.com/sandbox-egress",
          attachOIDCToken: true,
        },
      },
    },
  });
}
```

## Sizing Tiers

Supported sizing tiers are `micro`, `small`, `default`, `large`, and `xlarge`. See [`ring0.run`](https://ring0.run) for hardware specs and current pricing.

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```
