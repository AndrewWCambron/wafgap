/** Form data → API bodies, and small display helpers. Pure: tested in test/forms.test.ts. */
import { CloudflareCheckBodySchema, CreateProjectBodySchema, UpdateProjectBodySchema } from "@wafgap/shared";
import type { z } from "zod";

export type ActionResult = { status: "idle" } | { status: "ok"; message: string } | { status: "error"; message: string };
export const IDLE: ActionResult = { status: "idle" };

type Fields = { get(name: string): FormDataEntryValue | null };
const text = (f: Fields, name: string) => {
  const v = f.get(name);
  return typeof v === "string" ? v : "";
};

/** One per line or comma-separated; blanks dropped. Validation is the schema's job. */
export function parseHostnames(value: string): string[] {
  return value.split(/[\s,]+/).map((h) => h.trim()).filter(Boolean);
}

/** zod issues as "field: reason", never the submitted values (the token is one of them). */
function problems(error: z.ZodError): string {
  return error.issues
    .slice(0, 5)
    .map((i) => `${i.path.join(".") || "form"}: ${i.message}`)
    .join("; ");
}

export function createProjectBody(f: Fields): { ok: true; body: z.infer<typeof CreateProjectBodySchema> } | { ok: false; message: string } {
  const r = CreateProjectBodySchema.safeParse({
    name: text(f, "name"),
    githubInstallationId: Number(text(f, "installationId")),
    githubRepo: text(f, "repo"),
    hostnames: parseHostnames(text(f, "hostnames")),
    provider: "cloudflare",
    cloudflare: { zoneId: text(f, "zoneId").trim().toLowerCase(), apiToken: text(f, "apiToken").trim() },
  });
  return r.success ? { ok: true, body: r.data } : { ok: false, message: problems(r.error) };
}

export function cloudflareCheckBody(f: Fields): { ok: true; body: z.infer<typeof CloudflareCheckBodySchema> } | { ok: false; message: string } {
  const r = CloudflareCheckBodySchema.safeParse({ zoneId: text(f, "zoneId").trim().toLowerCase(), apiToken: text(f, "apiToken").trim() });
  return r.success ? { ok: true, body: r.data } : { ok: false, message: problems(r.error) };
}

/** Only the fields present in the form are sent. An empty webhook field with "remove" ticked clears it. */
export function updateProjectBody(f: Fields): { ok: true; body: z.infer<typeof UpdateProjectBodySchema> } | { ok: false; message: string } {
  const raw: Record<string, unknown> = {};
  if (f.get("name") !== null) raw.name = text(f, "name");
  // An unticked checkbox sends nothing, so the form marks that the field was shown.
  if (text(f, "pollEnabledShown") === "1") raw.pollEnabled = text(f, "pollEnabled") === "on";
  if (text(f, "githubIssuesEnabledShown") === "1") raw.githubIssuesEnabled = text(f, "githubIssuesEnabled") === "on";
  if (text(f, "removeSlack") === "on") raw.slackWebhookUrl = null;
  else if (text(f, "slackWebhookUrl").trim()) raw.slackWebhookUrl = text(f, "slackWebhookUrl").trim();
  const r = UpdateProjectBodySchema.safeParse(raw);
  return r.success ? { ok: true, body: r.data } : { ok: false, message: problems(r.error) };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Ids from the URL are checked before they go into an API path. */
export function isUuid(v: unknown): v is string {
  return typeof v === "string" && UUID.test(v);
}

export function formatWait(seconds: number | null): string {
  if (seconds === null || seconds <= 0) return "a moment";
  if (seconds < 90) return `${Math.ceil(seconds)} seconds`;
  return `${Math.ceil(seconds / 60)} minutes`;
}

/** Account deletion: the exact phrase to type (case and surrounding spaces don't matter). */
export const DELETE_ACCOUNT_PHRASE = "delete my account";
export function isDeleteAccountConfirmed(f: Fields): boolean {
  const v = f.get("confirm");
  return typeof v === "string" && v.trim().toLowerCase() === DELETE_ACCOUNT_PHRASE;
}
