# Terms of service

Last updated: 2026-12-21

These terms are an agreement between you and Andrew Cambron, an individual in the United States who runs WAFGap ("WAFGap", "we", "us"). They cover the hosted service at app.wafgap.com and api.wafgap.com (the "Service"). By creating an account or using the Service, you agree to them. If you use the Service for a company or other organization, you agree for it too, and confirm you're allowed to. If you don't agree, don't use the Service.

Our [privacy policy](https://app.wafgap.com/privacy) explains what data we collect and what we do with it.

## The Service

WAFGap reads the requests your Cloudflare WAF blocked, matches them to routes in your GitHub repository, and uses automated analysis, including a large language model (LLM), to estimate whether your code would have handled those attacks without the WAF. It can also open GitHub issues, post to Slack and send you a weekly email.

The Service has a free plan and a paid plan ("Pro"), described below. We may change the Service, add or remove features, change usage limits (some apply on every plan, such as daily analysis caps), or stop offering it. If we shut the Service down, we'll try to give you at least 30 days' notice, and we'll refund the unused part of any Pro period you've paid for.

## Plans, fees and billing

- **Free** includes one project. **Pro** includes more projects and higher daily analysis limits, as shown on your Account page and at checkout. Limits on either plan may change; we'll tell you before lowering Pro's limits during a period you've paid for.
- **Payment.** Pro is a subscription billed in advance each billing period at the price shown at checkout, plus any sales tax, VAT or similar tax that applies where you are. Payments are processed by Stripe's Link, which acts as the reseller and merchant of record for the purchase: it collects the payment and the tax, issues your receipts and invoices, and handles payment questions and disputes. Link's terms apply to the purchase itself; these terms apply to the Service. We never see or store your full card number.
- **Renewal.** Pro renews automatically at the end of each period until you cancel. We'll give you notice before any price change takes effect, and you can cancel before it does.
- **Cancellation.** Cancel at any time from **Account → Manage billing** (or your Link account). Pro stays on until the end of the period you've paid for and then ends; we don't give partial refunds for the rest of a period, except where the law requires it, as stated above, or as Link decides when handling a refund request.
- **Failed payments.** If a renewal payment fails, Pro stays on for up to 7 days while the payment is retried. If it still hasn't been paid, your account moves to the Free plan.
- **Moving to Free.** When Pro ends, your oldest project keeps running and your other projects are paused: they aren't polled or scanned, but their data stays until you delete it. Upgrading again resumes them.
- **Deleting your account** cancels Pro immediately, without a refund for the rest of the period.

## Your account

- You must be at least 16 years old and able to enter into a binding agreement.
- Keep your sign-in details secure. You're responsible for what happens under your account.
- One person per account. Don't share it or create accounts to get around limits.

## Only connect what you're allowed to

You may only connect Cloudflare zones, GitHub repositories, GitHub organizations and Slack workspaces that you own or are authorized to connect to the Service. By connecting them, you confirm that you have that authorization, including any approval your employer or client requires, and you allow us to access them as described in the privacy policy.

You're responsible for the permissions you grant: the Cloudflare API token you create, the repositories you install the WAFGap GitHub App on, and the Slack webhook you provide. You can revoke any of them at any time in Cloudflare, GitHub or Slack.

The blocked requests we read may contain personal data about visitors to your site, for example in query strings. You're responsible for having a lawful basis to share that data with us for this purpose.

## Acceptable use

Don't:

- use the Service on systems or code you're not authorized to analyze;
- try to access other users' data, or get around authentication, usage limits or other protections;
- probe, scan, load-test or disrupt the Service, except for good-faith security research under our [security policy](https://github.com/AndrewWCambron/wafgap/blob/main/SECURITY.md);
- use the Service to break the law or anyone else's rights, or to attack other people's systems;
- resell the hosted Service or provide it to others as your own product (the source code is a separate matter: see "Open source" below).

## Your content

You keep all rights to your code, data and settings ("Your Content"). You give us a limited permission to access, process, store and send Your Content only as needed to run the Service for you, including through the providers listed in the privacy policy (for example, sending handler files to Anthropic for analysis). We don't use Your Content to train models and we don't sell it.

If you send us feedback or suggestions, we may use them without any obligation to you.

## Results are not a guarantee

**Please read this section carefully.** Verdicts (likely exposed, likely handled, unclear, not applicable), reasoning, suggested fixes, dependency findings, issues, messages and emails are produced automatically, partly by an LLM that reads your code. They **can be wrong, incomplete or out of date**. A "likely handled" verdict does not mean the endpoint is secure, and the lack of a finding doesn't mean there's no vulnerability. The Service only sees attacks your WAF blocked, only the code it can match to a route, and only some frameworks.

The Service is not a security audit, penetration test or professional advice, and doesn't replace them. Keep your WAF. Review every result and suggested fix yourself before relying on it or changing your code. You're responsible for the security of your systems and for the decisions you make using the Service.

## Third-party services

The Service depends on services run by others, including Cloudflare, GitHub, Anthropic, Slack, Clerk, Vercel, Supabase, Stripe and Amazon Web Services. Your use of Cloudflare, GitHub and Slack is governed by your own agreements with them. We're not responsible for their availability or actions. WAFGap is not affiliated with or endorsed by Cloudflare, Inc., GitHub, Inc., Anthropic PBC or Slack Technologies; their names are used only to describe what the Service works with.

## Open source

The source code of WAFGap is available under the [GNU Affero General Public License v3.0](https://github.com/AndrewWCambron/wafgap/blob/main/LICENSE). That license, not these terms, governs your use of the code. These terms govern your use of the hosted Service. Neither gives you rights to the WAFGap name or to suggest that a service you run is ours.

## Suspension and termination

You can stop using the Service and delete your account at any time from **Account → Delete my account**. That deletes your data as described in the privacy policy.

We may suspend or close your account, or limit your use, if you break these terms, if your use creates a security, legal or cost risk to the Service or others, or if we stop offering the Service. Where reasonable, we'll tell you first and give you a chance to fix the problem or export what you need.

The sections "Your content" (feedback), "Results are not a guarantee", "Disclaimer of warranties", "Limitation of liability", "Indemnity" and "General" continue to apply after your account ends.

## Disclaimer of warranties

THE SERVICE IS PROVIDED "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTIES OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, TITLE, NON-INFRINGEMENT AND ACCURACY. WE DON'T WARRANT THAT THE SERVICE WILL BE UNINTERRUPTED, SECURE OR ERROR-FREE, OR THAT ITS RESULTS WILL BE ACCURATE OR WILL FIND EVERY VULNERABILITY. SOME JURISDICTIONS DON'T ALLOW THESE EXCLUSIONS, SO SOME MAY NOT APPLY TO YOU.

## Limitation of liability

TO THE MAXIMUM EXTENT PERMITTED BY LAW, WE WON'T BE LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, EXEMPLARY OR PUNITIVE DAMAGES, OR FOR ANY LOSS OF PROFITS, REVENUE, DATA OR GOODWILL, OR FOR SECURITY INCIDENTS OR BREACHES OF YOUR SYSTEMS, ARISING OUT OF OR RELATED TO THE SERVICE OR THESE TERMS, EVEN IF WE WERE TOLD THEY WERE POSSIBLE. OUR TOTAL LIABILITY FOR ALL CLAIMS RELATED TO THE SERVICE OR THESE TERMS IS LIMITED TO THE GREATER OF (A) THE AMOUNT YOU PAID US FOR THE SERVICE IN THE 12 MONTHS BEFORE THE CLAIM AND (B) US $50. THESE LIMITS APPLY TO ANY THEORY OF LIABILITY AND EVEN IF A REMEDY FAILS OF ITS ESSENTIAL PURPOSE. SOME JURISDICTIONS DON'T ALLOW THESE LIMITS, SO SOME MAY NOT APPLY TO YOU.

## Indemnity

To the extent permitted by law, you'll defend and hold us harmless against third-party claims, and the related costs and reasonable legal fees, that arise from your breach of these terms, from connecting systems or data you weren't authorized to connect, or from Your Content.

## Changes to these terms

We may update these terms. We'll change the date at the top, and for material changes we'll tell you by email or in the dashboard before they take effect. If you keep using the Service after changes take effect, you accept them. If you don't, stop using the Service and delete your account. The history of every change is public in this repository.

## General

- **Governing law.** These terms are governed by the laws of the State of Florida, USA, without regard to its conflict-of-laws rules. Disputes will be heard in the state or federal courts located in Florida, and you and we consent to their jurisdiction. Before filing a claim, please email us so we can try to resolve it informally.
- **Entire agreement.** These terms and the privacy policy are the whole agreement between you and us about the Service.
- **Severability and waiver.** If part of these terms can't be enforced, the rest still applies. Not enforcing a part now doesn't waive it.
- **Assignment.** You may not transfer these terms without our consent. We may transfer them to a successor who takes over the Service, such as a company we form to run it.
- **Notices.** We'll contact you at the email address on your account. You can contact us at [legal@wafgap.com](mailto:legal@wafgap.com). For privacy requests, use [privacy@wafgap.com](mailto:privacy@wafgap.com).
