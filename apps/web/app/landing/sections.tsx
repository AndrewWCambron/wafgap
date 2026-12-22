/**
 * The public landing page (M7). Server components, no client JS beyond Clerk's buttons.
 * Every claim here must match the code and docs (SETUP.md permissions, THREAT_MODEL, ROADMAP).
 */
import { SignInButton } from "@clerk/nextjs";
import Link from "next/link";
import { Pill } from "../badges";
import { verdictBadge } from "@/lib/verdicts";

export const REPO_URL = "https://github.com/AndrewWCambron/wafgap";


const primaryButton = "rounded bg-zinc-900 px-4 py-2 text-sm font-medium text-white hover:bg-zinc-700";
const plainButton = "rounded px-4 py-2 text-sm font-medium text-zinc-700 ring-1 ring-inset ring-zinc-300 hover:bg-zinc-100";

export function Hero() {
  return (
    <section className="grid items-center gap-10 py-10 lg:grid-cols-2">
      <div className="space-y-5">
        <h1 className="text-4xl font-semibold tracking-tight text-balance">Which of your endpoints are only safe because of your WAF?</h1>
        <p className="text-lg text-zinc-600">
          WAFGap reads the attacks Cloudflare blocked, finds the route each one targeted in your GitHub repo, and checks whether that
          code would have stopped the attack on its own.
        </p>
        <p className="text-zinc-600">
          A WAF rule can be bypassed, changed or skipped. When it is, you want to already know which endpoints were relying on it.
        </p>
        <div className="flex flex-wrap gap-3">
          <Link href="/sign-up" className={primaryButton}>
            Get started
          </Link>
          <Link href="/demo" className={plainButton}>
            See example findings
          </Link>
          <SignInButton>
            <button className={plainButton}>Sign in</button>
          </SignInButton>
        </div>
        <p className="text-sm text-zinc-500">For Express and Next.js apps behind Cloudflare, with the code on GitHub.</p>
      </div>
      <ExampleFinding />
    </section>
  );
}

/** public/demo.mp4: 21 s, 1280×610, no audio (recorded from the live demo project, browser chrome cropped). */
export function DemoVideo() {
  return (
    <section className="space-y-3 py-6" aria-labelledby="demo">
      <h2 id="demo" className="text-2xl font-semibold tracking-tight">See it work</h2>
      <p className="text-sm text-zinc-600">
        A finding, the analysis behind it, the GitHub issue WAFGap opened, and the issue closing when the finding is marked fixed.
      </p>
      <video
        className="w-full rounded-lg bg-white shadow-sm ring-1 ring-zinc-200"
        src="/demo.mp4"
        poster="/demo-poster.png"
        width={1280}
        height={610}
        autoPlay
        muted
        loop
        playsInline
        preload="metadata"
        aria-label="Demo: a likely exposed SQL injection finding, its analysis, the GitHub issue WAFGap opened, and the issue closing when the finding is marked fixed"
      />
    </section>
  );
}

/** The real result from the demo app (wafgap-demo-target), shown as the dashboard shows it. */
export function ExampleFinding() {
  return (
    <figure className="space-y-3 rounded-lg bg-white p-5 shadow-sm ring-1 ring-zinc-200">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-sm font-medium">GET /api/search</span>
        <Pill badge={verdictBadge("likely_exposed")} />
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-zinc-500">Attack class</dt>
        <dd>SQL injection</dd>
        <dt className="text-zinc-500">Blocked by Cloudflare</dt>
        <dd>2 requests</dd>
        <dt className="text-zinc-500">Confidence</dt>
        <dd>high</dd>
      </dl>
      <div className="space-y-1 text-sm">
        <p className="font-medium">Why</p>
        <p className="text-zinc-700">
          The handler reads <code className="font-mono text-xs">req.query.q</code> and concatenates it into the SQL string passed to{" "}
          <code className="font-mono text-xs">db.prepare()</code>, with no bound parameter. A payload like{" "}
          <code className="font-mono text-xs">%&apos; OR 1=1 --</code> rewrites the WHERE clause and exposes hidden rows.
        </p>
      </div>
      <div className="space-y-1 text-sm">
        <p className="font-medium">Suggested fix</p>
        <p className="text-zinc-700">Bind the search term as a parameter, escape LIKE wildcards, and check that q is a string.</p>
      </div>
      <p className="font-mono text-xs text-zinc-500">src/routes/api.js:8-11 · src/db.js:21</p>
      <figcaption className="border-t border-zinc-100 pt-3 text-xs text-zinc-500">
        A real finding from WAFGap&apos;s demo app. It also opened a GitHub issue with the same details.
      </figcaption>
    </figure>
  );
}

const STEPS = [
  { title: "Read blocked attacks", body: "WAFGap polls Cloudflare's firewall events every 15 minutes: path, method, rule and attack type. Never request bodies or client IPs." },
  { title: "Group them by route", body: "Events are matched to the routes in your repo and grouped by route, method and attack type. Plain code, no AI, so counts are exact." },
  { title: "Review the code once", body: "For each group, an LLM reads only the files behind that route and judges whether the code handles the attack. Re-run only when the code changes." },
  { title: "Tell you", body: "A GitHub issue for each likely exposed endpoint (private repos), an optional Slack message, and a weekly digest. Triage in the dashboard." },
];

export function HowItWorks() {
  return (
    <section className="space-y-6 py-10" aria-labelledby="how">
      <h2 id="how" className="text-2xl font-semibold tracking-tight">How it works</h2>
      <ol className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {STEPS.map((s, i) => (
          <li key={s.title} className="space-y-2 rounded-lg bg-white p-5 ring-1 ring-zinc-200">
            <p className="text-sm font-medium text-zinc-500">Step {i + 1}</p>
            <h3 className="font-semibold">{s.title}</h3>
            <p className="text-sm text-zinc-600">{s.body}</p>
          </li>
        ))}
      </ol>
      <p className="text-sm text-zinc-600">
        Each finding gets one of four verdicts: <Pill badge={verdictBadge("likely_exposed")} /> <Pill badge={verdictBadge("unclear")} />{" "}
        <Pill badge={verdictBadge("likely_handled")} /> <Pill badge={verdictBadge("not_applicable")} />. The raw blocked counts are always shown
        next to it. WAFGap also checks your lockfiles against OSV when Cloudflare blocks exploits for known CVEs.
      </p>
    </section>
  );
}

export function Access() {
  return (
    <section className="grid gap-6 py-10 lg:grid-cols-2" aria-labelledby="access">
      <div className="space-y-3">
        <h2 id="access" className="text-2xl font-semibold tracking-tight">What it needs</h2>
        <ul className="space-y-3 text-sm text-zinc-700">
          <li className="rounded-lg bg-white p-4 ring-1 ring-zinc-200">
            <p className="font-medium text-zinc-900">A Cloudflare API token</p>
            One permission: <strong>Zone → Analytics → Read</strong>, scoped to your zone. Read-only: WAFGap can&apos;t change your WAF or DNS.
          </li>
          <li className="rounded-lg bg-white p-4 ring-1 ring-zinc-200">
            <p className="font-medium text-zinc-900">The WAFGap GitHub App, on the repos you choose</p>
            <strong>Contents: read</strong> to find routes and read the handler code, <strong>Metadata: read</strong> (required by GitHub), and{" "}
            <strong>Issues: read and write</strong> to open and close finding issues.
          </li>
        </ul>
      </div>
      <div className="space-y-3">
        <h2 className="text-2xl font-semibold tracking-tight">Your data</h2>
        <ul className="list-disc space-y-2 pl-5 text-sm text-zinc-700">
          <li>No request bodies and no client IPs. Firewall events are kept for 30 days.</li>
          <li>Your Cloudflare token is encrypted with AWS KMS when you save it and is never shown again.</li>
          <li>Only the files behind a matched route are sent to the LLM, once per finding, with daily caps.</li>
          <li>Attack data and your code are treated as untrusted: the LLM gets no tools, and its answers are schema-checked.</li>
          <li>Issues are only opened in private repos, so a finding is never published.</li>
        </ul>
        <p className="text-sm text-zinc-600">
          Details:{" "}
          <Link href="/privacy" className="underline">
            privacy policy
          </Link>{" "}
          ·{" "}
          <a href={`${REPO_URL}/blob/main/docs/THREAT_MODEL.md`} className="underline">
            threat model
          </a>
        </p>
      </div>
    </section>
  );
}

const FAQ = [
  { q: "Does WAFGap replace my WAF?", a: "No. Keep the WAF. WAFGap tells you which endpoints depend on it, so you can fix the code behind them." },
  { q: "Can it see my traffic?", a: "Only what Cloudflare's firewall events include for blocked requests: path, query string, method, user agent, rule and attack type. Not bodies, not client IPs, not allowed traffic." },
  { q: "What does likely exposed mean?", a: "The code behind the route doesn't appear to defend against that attack, so it would reach vulnerable code if the WAF missed it. It's a judgement from reading the code, not a test against your app, so it can be wrong. Mark it as a false positive and it's closed." },
  { q: "Which frameworks does it support?", a: "Express and Next.js apps today (Next.js route handlers in app/ and API routes in pages/api), with the code in a GitHub repo and the site behind Cloudflare. FastAPI and Django are planned." },
  { q: "What does it cost?", a: "Free covers one project. Pro covers up to ten projects and five times as many code analyses per project per day, $19 a month plus any tax, sold through Link (Stripe's merchant of record service), which handles payment, tax and receipts. Cancel anytime from your account and Pro stays on until the end of the period you paid for." },
  { q: "What is sent to the LLM?", a: "For each finding: the handler's file and the local files it imports (at most four), plus the attack type and sanitized request metadata. Never your Cloudflare token." },
];

export function Faq() {
  return (
    <section className="space-y-4 py-10" aria-labelledby="faq">
      <h2 id="faq" className="text-2xl font-semibold tracking-tight">Questions</h2>
      <dl className="divide-y divide-zinc-200 rounded-lg bg-white ring-1 ring-zinc-200">
        {FAQ.map((f) => (
          <div key={f.q} className="space-y-1 p-5">
            <dt className="font-medium">{f.q}</dt>
            <dd className="text-sm text-zinc-600">{f.a}</dd>
          </div>
        ))}
      </dl>
      <div className="flex flex-wrap items-center gap-3 pt-2">
        <Link href="/sign-up" className={primaryButton}>
          Get started
        </Link>
        <a href={REPO_URL} className={plainButton}>
          View the source on GitHub
        </a>
      </div>
    </section>
  );
}

export function LandingFooter() {
  return (
    <footer className="flex flex-wrap gap-4 border-t border-zinc-200 py-6 text-sm text-zinc-500">
      <span>WAFGap</span>
      <a href={REPO_URL} className="hover:text-zinc-900">
        GitHub
      </a>
      <a href={`${REPO_URL}/blob/main/docs/ARCHITECTURE.md`} className="hover:text-zinc-900">
        Architecture
      </a>
      <a href={`${REPO_URL}/blob/main/docs/THREAT_MODEL.md`} className="hover:text-zinc-900">
        Threat model
      </a>
      <Link href="/privacy" className="hover:text-zinc-900">
        Privacy
      </Link>
      <Link href="/terms" className="hover:text-zinc-900">
        Terms
      </Link>
    </footer>
  );
}
