/** API contracts shared by web and backend (M3). */
import { z } from 'zod';
import { AttackClassSchema, CodeRefSchema, ConfidenceSchema, VerdictValueSchema } from './verdict';

export const API_ERROR_CODES = [
  'unauthorized',
  'not_found',
  'validation_error',
  'bad_request',
  'payload_too_large',
  'upstream_error',
  'internal_error',
  'conflict',
  'rate_limited',
] as const;
export type ApiErrorCode = (typeof API_ERROR_CODES)[number];

export const ApiErrorSchema = z.object({
  error: z.object({ code: z.enum(API_ERROR_CODES), message: z.string() }),
});
export type ApiError = z.infer<typeof ApiErrorSchema>;

export const MeResponseSchema = z.object({
  id: z.uuid(),
  githubLogin: z.string().nullable(),
});
export type MeResponse = z.infer<typeof MeResponseSchema>;

/** GET/PATCH /me/settings (M7). emailDigest: the weekly digest email, on by default. */
export const MeSettingsSchema = z.object({ emailDigest: z.boolean() });
export type MeSettings = z.infer<typeof MeSettingsSchema>;
export const UpdateMeSettingsBodySchema = z.strictObject({ emailDigest: z.boolean() });

/** POST /email/unsubscribe (M7): public, authorized by the signed link's u + t only. */
export const EmailUnsubscribeQuerySchema = z.object({
  u: z.uuid(),
  t: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
});

// ---------------------------------------------------------------------------------------------
// M3 read/edit endpoints. Dates are ISO strings. Untrusted attack text (paths, queries, user
// agents, rule descriptions) is returned as plain strings: clients must render it as text.
// ---------------------------------------------------------------------------------------------

const IsoDate = z.iso.datetime({ offset: true });
const Uuid = z.uuid();

export const FINDING_STATUSES = ['open', 'fixed', 'false_positive', 'ignored'] as const;
export const FindingStatusSchema = z.enum(FINDING_STATUSES);
export type FindingStatus = z.infer<typeof FindingStatusSchema>;

export const EXPOSURE_STATES = ['exposed', 'not_exposed', 'not_in_osv', 'no_npm_packages', 'no_lockfile', 'error'] as const;
export const ExposureStateSchema = z.enum(EXPOSURE_STATES);

/** One page of a cursor-paginated list. Pass nextCursor back as `cursor`; null = last page. */
export function pageSchema<T extends z.ZodType>(item: T) {
  return z.object({ items: z.array(item), nextCursor: z.string().nullable() });
}

/** THREAT_MODEL T7: Slack incoming-webhook URLs only. Write-only: never returned. */
export const SLACK_WEBHOOK_RE = /^https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9_/-]{1,200}$/;

export const ProjectSchema = z.object({
  id: Uuid,
  name: z.string(),
  provider: z.literal('cloudflare'),
  cloudflare: z.object({ zoneId: z.string() }),
  githubRepo: z.string(),
  githubDefaultBranch: z.string(),
  hostnames: z.array(z.string()),
  framework: z.string(),
  pollEnabled: z.boolean(),
  /** One GitHub Issue per likely_exposed finding (private repos only). */
  githubIssuesEnabled: z.boolean(),
  slackWebhookConfigured: z.boolean(),
  lastPolledAt: IsoDate.nullable(),
  lastEventAt: IsoDate.nullable(),
  createdAt: IsoDate,
});
export type ProjectDto = z.infer<typeof ProjectSchema>;

export const ProjectListSchema = z.object({ items: z.array(ProjectSchema) });

/**
 * GET /projects/:id/usage (M7): this project's limits. The service-wide daily limit is never
 * exposed as a number; `analysisAvailable` is false when either limit is used up for today.
 */
export const ProjectUsageSchema = z.object({
  /** The UTC day the analysis count is for, and when it resets (next 00:00 UTC). */
  day: z.iso.date(),
  resetsAt: IsoDate,
  /** The owner's plan (M9): it sets the daily analysis limit. */
  plan: z.enum(['free', 'pro']),
  analyses: z.object({ used: z.number().int().nonnegative(), limit: z.number().int().nonnegative() }),
  analysisAvailable: z.boolean(),
  findings: z.object({
    count: z.number().int().nonnegative(),
    limit: z.number().int().positive(),
    /** Stored and counted, but not analyzed: over the per-project findings limit. */
    overLimit: z.number().int().nonnegative(),
    /** Not analyzed: no matching route in the repository. */
    noRouteInRepo: z.number().int().nonnegative(),
    /** Not analyzed yet (queued, or waiting for the daily limit). */
    waiting: z.number().int().nonnegative(),
  }),
});
export type ProjectUsage = z.infer<typeof ProjectUsageSchema>;

/**
 * GET /billing (M9, DECISIONS #58): the caller's plan, from Stripe webhooks only. `paused` lists
 * the caller's projects beyond the plan's allowance (not polled). `checkoutAvailable`: billing is
 * configured on this server (the Upgrade and Manage buttons work).
 */
export const BillingSummarySchema = z.object({
  plan: z.enum(['free', 'pro']),
  status: z.enum(['incomplete', 'incomplete_expired', 'trialing', 'active', 'past_due', 'canceled', 'unpaid', 'paused']).nullable(),
  /** Pro access ends at this time unless the subscription renews (null on Free). */
  proUntil: IsoDate.nullable(),
  currentPeriodEnd: IsoDate.nullable(),
  cancelAtPeriodEnd: z.boolean(),
  /** A renewal payment failed; Pro continues until proUntil while Stripe retries. */
  paymentFailed: z.boolean(),
  hasCustomer: z.boolean(),
  checkoutAvailable: z.boolean(),
  projects: z.object({ count: z.number().int().nonnegative(), limit: z.number().int().positive(), paused: z.array(z.uuid()) }),
  limits: z.object({
    free: z.object({ projects: z.number().int().positive(), analysesPerProjectPerDay: z.number().int().nonnegative() }),
    pro: z.object({ projects: z.number().int().positive(), analysesPerProjectPerDay: z.number().int().nonnegative() }),
  }),
});
export type BillingSummary = z.infer<typeof BillingSummarySchema>;

/** POST /billing/checkout and POST /billing/portal: a Stripe-hosted page to send the browser to. */
const stripeHosted = (host: string) =>
  z.url({ protocol: /^https$/ }).refine((u) => new URL(u).hostname === host, `must be a ${host} URL`);
export const BillingCheckoutResponseSchema = z.object({ url: stripeHosted('checkout.stripe.com') });
export const BillingPortalResponseSchema = z.object({ url: stripeHosted('billing.stripe.com') });

/**
 * projects.discovery (M8, DECISIONS #57): the worker's last route-discovery summary for the repo.
 * `detected` (framework ids from file names and manifests) is only filled when no routes were found.
 */
export const RepoDiscoverySchema = z.object({
  checkedAt: IsoDate,
  commitSha: z.string().regex(/^[0-9a-f]{40}$/),
  routes: z.object({ express: z.number().int().nonnegative(), nextjs: z.number().int().nonnegative() }),
  detected: z.array(z.string().regex(/^[a-z]{1,32}$/)).max(32),
});
export type RepoDiscovery = z.infer<typeof RepoDiscoverySchema>;

/** GET /projects/:id/coverage (M8): can WAFGap analyze this repo, and what went unmatched. */
export const ProjectCoverageSchema = z.object({
  windowDays: z.number().int().positive(),
  /** Blocked requests in the window, and how many matched no route in the repo. */
  blockedRequests: z.object({ total: z.number().int().nonnegative(), unmatched: z.number().int().nonnegative() }),
  /** null until a poll with events has read the repo. */
  discovery: z
    .object({
      checkedAt: IsoDate,
      commitSha: z.string(),
      routes: z.object({ express: z.number().int().nonnegative(), nextjs: z.number().int().nonnegative() }),
      detected: z.array(z.object({ id: z.string(), name: z.string(), supported: z.boolean() })),
    })
    .nullable(),
});
export type ProjectCoverage = z.infer<typeof ProjectCoverageSchema>;

export const UpdateProjectBodySchema = z
  .strictObject({
    name: z.string().trim().min(1).max(100).optional(),
    pollEnabled: z.boolean().optional(),
    githubIssuesEnabled: z.boolean().optional(),
    /** null removes the webhook. */
    slackWebhookUrl: z.string().regex(SLACK_WEBHOOK_RE, 'must be a https://hooks.slack.com/services/ URL').nullable().optional(),
  })
  .refine((b) => Object.keys(b).length > 0, 'nothing to update');
export type UpdateProjectBody = z.infer<typeof UpdateProjectBodySchema>;

/** Query parameters every list takes. Unknown parameters are ignored. */
export const ListQuerySchema = z.object({
  cursor: z.string().max(500).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
});

export const ScanSchema = z.object({
  id: Uuid,
  trigger: z.enum(['schedule', 'manual']),
  status: z.enum(['queued', 'running', 'succeeded', 'failed']),
  eventsFetched: z.number().int(),
  eventsInserted: z.number().int(),
  findingsTouched: z.number().int(),
  analysesRun: z.number().int(),
  /** Redacted, safe to show. */
  error: z.string().nullable(),
  startedAt: IsoDate.nullable(),
  finishedAt: IsoDate.nullable(),
  createdAt: IsoDate,
});
export const ScanPageSchema = pageSchema(ScanSchema);

export const ListEventsQuerySchema = ListQuerySchema.extend({
  path: z.string().min(1).max(2048).optional(),
  attackClass: AttackClassSchema.optional(),
  since: IsoDate.optional(),
  until: IsoDate.optional(),
  /** Events grouped into this finding (the finding detail page's samples). */
  findingId: z.uuid().optional(),
});

export const AttackEventSchema = z.object({
  id: z.number().int(),
  requestId: z.string(),
  occurredAt: IsoDate,
  action: z.string(),
  source: z.string(),
  ruleId: z.string().nullable(),
  ruleDescription: z.string().nullable(),
  attackClass: AttackClassSchema,
  method: z.string().nullable(),
  host: z.string().nullable(),
  path: z.string(),
  query: z.string().nullable(),
  userAgent: z.string().nullable(),
  country: z.string().nullable(),
  matchedRoute: z.string().nullable(),
  findingId: Uuid.nullable(),
});
export const AttackEventPageSchema = pageSchema(AttackEventSchema);

export const ListFindingsQuerySchema = ListQuerySchema.extend({
  verdict: VerdictValueSchema.optional(),
  status: FindingStatusSchema.optional(),
  /** Exact route pattern, e.g. /api/users/:id */
  path: z.string().min(1).max(2048).optional(),
});

export const FindingSchema = z.object({
  id: Uuid,
  routePattern: z.string(),
  method: z.string(),
  attackClass: AttackClassSchema,
  verdict: VerdictValueSchema.nullable(),
  confidence: ConfidenceSchema.nullable(),
  reasoning: z.string().nullable(),
  suggestedFix: z.string().nullable(),
  codeRefs: z.array(CodeRefSchema),
  injectionSuspected: z.boolean(),
  analysisNote: z.string().nullable(),
  analyzedCommitSha: z.string().nullable(),
  analyzedAt: IsoDate.nullable(),
  model: z.string().nullable(),
  promptVersion: z.string().nullable(),
  eventCount: z.number().int(),
  firstSeen: IsoDate,
  lastSeen: IsoDate,
  status: FindingStatusSchema,
  githubIssueNumber: z.number().int().nullable(),
});
export const FindingPageSchema = pageSchema(FindingSchema);

export const UpdateFindingBodySchema = z.strictObject({ status: FindingStatusSchema });

export const ListDependencyFindingsQuerySchema = ListQuerySchema.extend({
  exposure: ExposureStateSchema.optional(),
  status: FindingStatusSchema.optional(),
});

export const DependencyExposureSchema = z.object({
  name: z.string(),
  installedVersion: z.string(),
  lockfile: z.string(),
  locations: z.array(z.string()),
  fixedIn: z.string().nullable(),
});

export const DependencyFindingSchema = z.object({
  id: Uuid,
  vulnId: z.string(),
  ruleIds: z.array(z.string()),
  eventCount: z.number().int(),
  firstSeen: IsoDate,
  lastSeen: IsoDate,
  exposure: ExposureStateSchema.nullable(),
  exposures: z.array(DependencyExposureSchema),
  advisoryIds: z.array(z.string()),
  osvSummary: z.string().nullable(),
  checkNote: z.string().nullable(),
  checkedAt: IsoDate.nullable(),
  status: FindingStatusSchema,
  githubIssueNumber: z.number().int().nullable(),
});
export const DependencyFindingPageSchema = pageSchema(DependencyFindingSchema);

// GitHub App linking (DECISIONS #33/#34).
export const GitHubAuthorizeUrlResponseSchema = z.object({ url: z.url() });

export const LinkInstallationsBodySchema = z.strictObject({
  code: z.string().regex(/^[A-Za-z0-9_-]{1,100}$/),
  state: z.string().min(1).max(600),
});

export const GitHubInstallationSchema = z.object({
  installationId: z.number().int().positive(),
  accountLogin: z.string(),
  accountType: z.enum(['User', 'Organization']),
  suspended: z.boolean(),
});

export const LINK_SKIP_REASONS = ['not_org_admin', 'other_account', 'linked_to_another_user'] as const;
export type LinkSkipReason = (typeof LINK_SKIP_REASONS)[number];

export const LinkInstallationsResponseSchema = z.object({
  linked: z.array(GitHubInstallationSchema),
  skipped: z.array(z.object({ installationId: z.number().int(), accountLogin: z.string(), reason: z.enum(LINK_SKIP_REASONS) })),
  truncated: z.boolean(),
});

export const GitHubInstallationListSchema = z.object({ items: z.array(GitHubInstallationSchema) });

export const InstallationRepositoryListSchema = z.object({
  items: z.array(z.object({ fullName: z.string(), defaultBranch: z.string(), private: z.boolean() })),
  truncated: z.boolean(),
});

// POST /projects (DECISIONS #29: a union on `provider`, only Cloudflare today).
/** Same rule as the DB's valid_hostnames(): lowercase DNS names, at least two labels, no wildcards. */
export const HOSTNAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
export const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

const HostnameSchema = z.string().trim().toLowerCase().max(253).regex(HOSTNAME_RE, 'must be a hostname such as app.example.com (no scheme, path, port or wildcard)');

/** The Cloudflare part of POST /projects; also the body of POST /cloudflare/check. */
export const CloudflareCredentialsSchema = z.strictObject({
  zoneId: z.string().regex(/^[0-9a-f]{32}$/, 'must be the 32-character zone ID'),
  /** Write-only. Encrypted before it is stored; never returned or logged. */
  apiToken: z.string().regex(/^\S{20,200}$/, 'must be a Cloudflare API token'),
});

const CloudflareProjectBodySchema = z.strictObject({
  name: z.string().trim().min(1).max(100),
  githubInstallationId: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  githubRepo: z.string().max(200).regex(GITHUB_REPO_RE, 'must be owner/name').refine((v) => v.split('/').every((p) => p !== '.' && p !== '..'), 'must be owner/name'),
  hostnames: z.array(HostnameSchema).min(1).max(20).refine((hs) => new Set(hs).size === hs.length, 'must not repeat'),
  provider: z.literal('cloudflare'),
  cloudflare: CloudflareCredentialsSchema,
});

export const CreateProjectBodySchema = z.discriminatedUnion('provider', [CloudflareProjectBodySchema]);
export type CreateProjectBody = z.infer<typeof CreateProjectBodySchema>;

export const CloudflareCheckBodySchema = CloudflareCredentialsSchema;
export const CloudflareCheckResponseSchema = z.object({ ok: z.literal(true) });
