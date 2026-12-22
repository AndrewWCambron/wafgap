# Privacy policy

Last updated: 2026-12-22

WAFGap ("we") is run by Andrew Cambron, an individual in the United States, who is responsible for the personal data described here. It is a service that reads the attacks Cloudflare's WAF blocked on your site, matches them to the routes in your GitHub repository, and checks whether your code would have handled them without the WAF. This page explains what data we collect to do that, where it goes, how long we keep it, and how to delete it. It describes what the code in this repository does; if the two ever disagree, the code is a bug to fix and we'll correct it.

Questions or requests: [privacy@wafgap.com](mailto:privacy@wafgap.com). Using the service is also governed by our [terms of service](https://app.wafgap.com/terms). Security issues: see [SECURITY.md](https://github.com/AndrewWCambron/wafgap/blob/main/SECURITY.md).

## What we store

**Your account.** Sign-in is handled by Clerk, which stores your email address, name and sign-in methods. Our database stores only Clerk's ID for you and, after you link GitHub, your GitHub username and the IDs of the GitHub App installations you link, plus whether you get the weekly email and the last week it was sent. To send that email, we read your email address from Clerk at the moment of sending; we don't store it.

**Your plan.** If you upgrade to Pro, the purchase is made through Link, Stripe's merchant of record service: Stripe and Link collect your card details, billing name, email address and billing address (to calculate tax), and may offer you a Link account to manage the subscription. We never see your card number. Our database stores only Stripe's customer and subscription IDs for you, the subscription's status, when the current period ends, whether it's set to cancel, and until when you have Pro.

**Your projects.** For each project: its name, your Cloudflare zone ID and hostnames, the GitHub repository and installation it uses, your settings (polling, GitHub issues), and the Slack webhook URL if you add one. Your **Cloudflare API token** and your **Slack webhook URL** are encrypted with AWS KMS as soon as they arrive, bound to that project, and never shown again.

**Blocked requests from Cloudflare.** For each request your WAF blocked, we store: the time, Cloudflare's request ID, the action and rule (ID and description), the attack type, the HTTP method, host, path, query string (cut to 2 KB), user agent, country, and the route it matched, plus Cloudflare's record of those same fields. **We never request client IP addresses**, and request bodies aren't available from Cloudflare. These requests usually come from attackers and scanners, but they can include data about your site's visitors (for example in a query string), so treat them as personal data you share with us.

**Findings.** For each group of blocked requests (route × method × attack type): counts and first/last seen times, the verdict, confidence, the analysis's reasoning and suggested fix, code references (file paths, line numbers and a short note), the commit analyzed, the model and prompt version, your triage status, and the GitHub issue number. Dependency findings add the vulnerability IDs and the package names and versions from your lockfiles.

**Scans.** When each poll ran, how many events and analyses it involved, and LLM token counts.

**Daily usage counts.** To enforce the daily analysis limits, we count analyses per day for your account ID and, on the Free plan, for your Cloudflare zone ID. These counts are kept for about two days **even if you delete the project or your account**, so that deleting can't be used to get around the limits. They contain nothing else.

**Your source files are not stored, but analysis results can quote short pieces of your code.** To find your routes, we read your repository's source files from GitHub (at most 300 files / 8 MB per commit) and its `tsconfig.json`/`jsconfig.json` files (to follow import aliases like `@/lib/db`), and parse them without running them; to check dependencies, we read your lockfiles. When no routes are found, we also read up to 10 dependency manifests (such as `package.json` or `requirements.txt`) to name the framework you use. For each analysis we read the route's handler file and up to three local files it imports, at a specific commit. All of this is kept only in memory while the job runs (and briefly reused by the next jobs on the same server for the same commit), and only the handler and its imports are sent to Anthropic. What we keep is the analysis itself (the reasoning, the suggested fix and a short note per code reference), which the LLM writes about your code and which can include short snippets of it; the file paths and line numbers; a fingerprint (hash) to know when the code changed; and per project a summary of the last route check: the commit, how many routes were found per framework, and the names of the frameworks we detected.

## Where your data goes

| Service | What it receives | Why |
|---|---|---|
| **Anthropic** (Claude API) | For each finding: the handler file and up to three files it imports, the route, method and attack type, the number of blocked requests, and a few sample requests (method, path, query string, user agent, rule description). Never your Cloudflare token. | To judge whether the code handles the attack. Anthropic doesn't use API inputs or outputs to train its models and deletes them within 30 days, except content its safety systems flag ([Anthropic's policy](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data)). |
| **GitHub** | Read-only requests for your code, and issues and comments in your **private** repositories, if GitHub issues are on. | To find routes, read handlers, and notify you. Issues are never opened in public repositories. |
| **Slack** | A short message per newly exposed finding: method, route, attack type, confidence, count and links. No code or analysis text. | Only if you add a webhook. |
| **Amazon SES** (AWS) | Your email address and the weekly digest: per project, its name, counts, and the method, route and attack type of endpoints that look exposed, with links. No attack data, code or analysis text. | The weekly email, on by default. Weeks without activity send nothing. |
| **Cloudflare** | Read-only queries made with your token. | To fetch blocked requests. |
| **Stripe (Link)** | Only if you upgrade: our ID for your account, and what you enter at checkout (card, name, email, billing address). | Link is the seller of record for the purchase: it takes the payment, calculates and remits tax, sends receipts and handles payment support. Stripe is responsible for its own handling of this data ([Stripe's privacy policy](https://stripe.com/privacy), [Link's privacy policy](https://link.com/privacy)). |
| **OSV.dev** | Public vulnerability IDs and package names. Never your code. | To check dependency versions. |

We use these providers to run the service:

| Provider | Role | Location |
|---|---|---|
| Clerk | Sign-in and accounts | United States |
| Vercel | Hosts the dashboard (app.wafgap.com) | United States |
| Amazon Web Services | Runs the API and background jobs, encryption keys (KMS), secrets, logs, encrypted database backups (S3), the weekly email (SES) | United States (us-east-1) |
| Supabase | Database | United States (East) |
| Cloudflare | Protects our own API (api.wafgap.com) and handles @wafgap.com email | Global network |
| Stripe (Link) | Payments, tax and subscriptions as merchant of record (Pro only) | United States |
| Anthropic | Code analysis (above) | United States |
| GitHub | Code access and issues (above) | United States |

We don't sell your data, share it for advertising, or use it to train models.

**Your site's visitors.** For data about your site's visitors that appears in blocked requests, you decide what to share with us and we process it only to run the service for you, as described here. If your organization needs a data processing agreement, email privacy@wafgap.com.

**International users.** WAFGap is run from the United States, and the providers above process data there (Cloudflare globally). If you use it from outside the US, your data is transferred to and processed in the US. If you're in the EU, the UK or a similar jurisdiction, we process your account and project data to provide the service you signed up for (performance of a contract), and for security and abuse prevention (legitimate interests).

## How long we keep it

| Data | Kept |
|---|---|
| Blocked requests | 30 days, then deleted automatically |
| Server logs (AWS) | 14 days. They record API request methods and URLs, job outcomes and counts, and sometimes repository file paths; never tokens, webhook URLs or source code |
| Projects, findings, scans | Until you delete the project or your account |
| Daily usage counts (account ID, zone ID, number of analyses) | About 2 days, even after you delete the project or account |
| Database backups | About 14 days, then deleted automatically. They hold everything above except the blocked requests themselves and the daily usage counts, so data you delete stays in them until they expire |
| Your account | Until you delete it |
| Billing records at Stripe | Your Stripe customer is deleted with your account; Stripe keeps payment and tax records as the law requires |
| Code sent to Anthropic | Deleted by Anthropic within 30 days (see above) |

## Cookies

Only the cookies Clerk needs to keep you signed in. No analytics, no advertising and no tracking cookies.

## Your choices

- **Delete a project:** project page → Delete project. This removes its token, blocked requests, findings and scans from our database at once; daily usage counts expire within about 2 days and backups within about 14.
- **Turn off notifications:** project settings → GitHub issues and Slack webhook.
- **Turn off the weekly email:** **Account** → Turn off the weekly email, or the unsubscribe link in any of the emails.
- **Delete your account:** **Account** → Delete my account. This removes every project and everything under it, your GitHub links, and your sign-in, right away, and cancels a Pro subscription. Daily usage counts under your old account ID and zone ID expire within about 2 days. Database backups that still hold your data expire within about 14 days; we use them only to recover from a failure, and if we ever do, we delete your data again. The WAFGap GitHub App stays installed until you remove it in [GitHub's settings](https://github.com/settings/installations), and issues already opened stay in your repositories.
- **See or correct your data:** most of it is visible in the dashboard. For anything else, or to ask what we hold about you, email privacy@wafgap.com.
- **Your rights:** depending on where you live, you may have the right to access, correct, delete or export your personal data, to object to or restrict how we use it, and to complain to your data protection authority. Email privacy@wafgap.com and we'll respond within 30 days.

## Security

Tokens are encrypted with AWS KMS and decrypted only inside the job that needs them. Every project is scoped to its owner. Attack data and code are treated as untrusted input to the LLM, which has no tools. Details: [threat model](https://github.com/AndrewWCambron/wafgap/blob/main/docs/THREAT_MODEL.md).

## Children

WAFGap is not directed at children, and you must be at least 18 to use it. If you believe a child has given us personal data, email privacy@wafgap.com and we'll delete it.

## Changes

We'll update this page when what we collect or where it goes changes, and note the date at the top. The history of every change is public in this repository.
