# Security policy

WAFGap stores Cloudflare API tokens and reads customers' source code, so we take reports seriously.

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through GitHub: on this repository, go to **Security → Report a vulnerability** ([direct link](https://github.com/AndrewWCambron/wafgap/security/advisories/new)).

Include what you found, how to reproduce it, and what an attacker could do with it. You'll get an acknowledgement within a few days, and we'll keep you updated until it's fixed. With your agreement, we'll credit you in the advisory.

## Scope

- The hosted service at `app.wafgap.com` and `api.wafgap.com`, and the code in this repository.
- Of particular interest: cross-tenant access, token or secret exposure, prompt injection that changes a verdict or leaks data, webhook forgery, and content injection into GitHub issues or Slack messages. The [threat model](docs/THREAT_MODEL.md) lists what we defend against.

Please don't run load tests or automated scanners against the hosted service, and don't access other users' data. Test with your own accounts and projects.
