# Review rules

For anyone reviewing a WAFGap pull request, human or Claude.

- Failure in this repo means a customer's Cloudflare token, Slack webhook or source code leaks, one user sees another user's project, or a report says "likely handled" when the route is exposed. Anything that could cause one of these is always **Important**.
- Check every change against the rules in `docs/THREAT_MODEL.md` and the security rules in `CLAUDE.md`. These are always Important:
  - a project-scoped route that doesn't go through `requireProject`
  - a prompt built outside `buildAnalysisPrompt`, or LLM output used without `validateVerdict`
  - a token or secret that could reach a log, a response or a job payload
  - a webhook body parsed before its signature is checked
  - LLM output that gates or hides deterministic results
- A new route without a two-user isolation test, or security logic without tests, is Important.
- A schema change needs a new migration (never an edited one) and regenerated `generated.ts`. A prompt or verdict schema change needs a `PROMPT_VERSION` bump.
- Changes to `.claude/`, `.github/`, `scripts/check.sh` or `infra/` IAM get a closer look: they change what's enforced.
- Style and naming are Nits. Report five at most.
