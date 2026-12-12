/**
 * zod schemas for the parts of an OSV record we use (https://ossf.github.io/osv-schema/).
 * OSV responses are external input: validate, ignore unknown fields, cap sizes in normalize.ts.
 */
import { z } from 'zod';

/** OSV IDs: CVE-…, GHSA-…, PYSEC-…, GO-…, RUSTSEC-…, OSV-…, … Prefix + body, no slashes. */
export const OSV_ID_RE = /^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9._:-]{1,64}$/;
export const OsvIdSchema = z.string().regex(OSV_ID_RE);

export const OsvEventSchema = z
  .object({
    introduced: z.string().max(200).optional(),
    fixed: z.string().max(200).optional(),
    last_affected: z.string().max(200).optional(),
    limit: z.string().max(200).optional(),
  })
  .refine((e) => Object.values(e).filter((v) => v !== undefined).length === 1, 'event must have exactly one field');

/**
 * The OSV spec says a range has `fixed` or `last_affected`, not both, but real records break it
 * (e.g. CVE-2025-55182's GIT ranges). We accept both: rejecting would drop real data, and the
 * version matcher evaluates events in order anyway.
 */
export const OsvRangeSchema = z.object({
  type: z.string().max(32),
  repo: z.string().max(500).nullish(),
  events: z.array(OsvEventSchema).max(1000),
});

export const OsvAffectedSchema = z.object({
  package: z
    .object({
      ecosystem: z.string().min(1).max(100),
      name: z.string().min(1).max(300),
      purl: z.string().max(500).nullish(),
    })
    .nullish(),
  ranges: z.array(OsvRangeSchema).max(1000).nullish(),
  versions: z.array(z.string().max(200)).nullish(),
});

export const OsvVulnSchema = z.object({
  id: OsvIdSchema,
  modified: z.string().nullish(),
  aliases: z.array(z.string().max(100)).max(500).nullish(),
  summary: z.string().nullish(),
  affected: z.array(OsvAffectedSchema).nullish(),
});
export type OsvVuln = z.infer<typeof OsvVulnSchema>;

/** Error body (e.g. 404 `{ "code": 5, "message": "Vulnerability not found" }`). */
export const OsvErrorSchema = z.object({ code: z.number().int(), message: z.string().max(1000).optional() });
