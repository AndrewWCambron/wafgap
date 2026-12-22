/**
 * The saved findings behind the public /demo pages: real analyses of our own test app, written by
 * scripts/gen-demo.mjs. Static data only: no API, no database, no user.
 */
import { AttackClassSchema, CodeRefSchema, ConfidenceSchema, RouteFrameworkSchema, VerdictValueSchema, type VerdictValue } from "@wafgap/shared";
import { z } from "zod";
import raw from "./demo-findings.json";

export const DemoSchema = z.strictObject({
  generatedAt: z.iso.datetime(),
  findings: z
    .array(
      z.strictObject({
        slug: z.string().regex(/^[a-z0-9-]+$/),
        method: z.string(),
        routePattern: z.string().startsWith("/"),
        framework: RouteFrameworkSchema,
        attackClass: AttackClassSchema,
        verdict: VerdictValueSchema,
        confidence: ConfidenceSchema,
        injectionSuspected: z.boolean(),
        reasoning: z.string().min(1),
        suggestedFix: z.string(),
        codeRefs: z.array(CodeRefSchema),
        model: z.string(),
        promptVersion: z.string(),
        requests: z.array(z.strictObject({ method: z.string(), path: z.string(), query: z.string().nullable(), ruleDescription: z.string() })).min(1),
      }),
    )
    .min(1),
});
export type DemoFinding = z.infer<typeof DemoSchema>["findings"][number];

const ORDER: Record<VerdictValue, number> = { likely_exposed: 0, unclear: 1, likely_handled: 2, not_applicable: 3 };

const demo = DemoSchema.parse(raw);
export const DEMO_GENERATED_AT = demo.generatedAt;
/** Exposed first; otherwise in the eval's order. */
export const DEMO_FINDINGS: readonly DemoFinding[] = [...demo.findings].sort((a, b) => ORDER[a.verdict] - ORDER[b.verdict]);

export const demoFinding = (slug: string): DemoFinding | undefined => DEMO_FINDINGS.find((f) => f.slug === slug);

/** The request line as sent: path, plus "?query" when there is one. */
export const requestLine = (r: DemoFinding["requests"][number]) => `${r.path}${r.query ? `?${r.query}` : ""}`;
