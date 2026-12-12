# WAFGap

**Find the endpoints that are only safe because your WAF is in front of them.**

**Why:** about half of surveyed organizations rely on a WAF to cover known flaws: 14% use it instead of patching and 36% as a temporary safeguard ([Dark Reading, 2022](https://www.darkreading.com/cyberattacks-data-breaches/half-of-orgs-use-web-application-firewalls-to-paper-over-flaws)). WAFGap shows where that's the case in your code.

WAFGap reads the attacks Cloudflare blocked on your site, matches them to the routes in your GitHub repo, and uses an LLM to check whether your code would have handled each attack on its own. You get a short list: *likely exposed*, *likely handled*, or *unclear*, with the exact lines that matter.

> Status: early development. See [docs/ROADMAP.md](docs/ROADMAP.md).

## How it works
1. **Ingest** blocked WAF events from the Cloudflare GraphQL Analytics API (no client IPs stored).
2. **Group** events into findings: route × method × attack class (deterministic, not AI).
3. **Analyze** each finding once: the route's source plus sanitized attack metadata go to an LLM in a prompt-injection-hardened format, and the output is schema-validated.
4. **Notify** via a GitHub Issue (and optionally Slack) when something looks exposed.

Details: [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Decisions](docs/DECISIONS.md)

## Development
```bash
pnpm install
pnpm typecheck && pnpm test
```
First-time setup (accounts, keys, GitHub App, Cloudflare token): [docs/SETUP.md](docs/SETUP.md).
