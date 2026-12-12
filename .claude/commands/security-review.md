---
description: Security review of uncommitted changes (or a path) against the threat model
---
Review `git diff` (or, if given, the files at: $ARGUMENTS) against `docs/THREAT_MODEL.md` and the security rules in `CLAUDE.md`.

Check specifically:
- Tokens or secrets: logged, returned, persisted in plaintext, or put into job payloads?
- Project-scoped queries: every one goes through `requireProject`? Is there a two-user isolation test?
- LLM: prompts built only via `buildAnalysisPrompt`? Output only via `validateVerdict`? Any new tools given to the model? Can a verdict hide event counts?
- Cost: any path where attacker-controlled volume triggers LLM calls without the caps?
- Input validation: zod at every boundary (HTTP, Cloudflare, GitHub, LLM)?
- Web: any `dangerouslySetInnerHTML` or unescaped rendering of event data?
- Webhooks: HMAC verified with a constant-time comparison before parsing?
- SSRF: any user-supplied URL fetched without validation?

Report findings ranked by severity, each with file:line, the concrete failure scenario and a fix. If nothing is wrong, say so plainly. Don't invent issues.
