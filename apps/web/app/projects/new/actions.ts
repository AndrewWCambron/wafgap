"use server";

import { CloudflareCheckResponseSchema, ProjectSchema } from "@wafgap/shared";
import { redirect } from "next/navigation";
import { actionError } from "@/lib/actions";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { cloudflareCheckBody, createProjectBody, type ActionResult } from "@/lib/forms";

/** "Test connection": the API checks the token against the zone and stores nothing. */
export async function testConnection(_prev: ActionResult, form: FormData): Promise<ActionResult> {
  await requireUser();
  const parsed = cloudflareCheckBody(form);
  if (!parsed.ok) return { status: "error", message: parsed.message };
  try {
    await api.post("/cloudflare/check", parsed.body, CloudflareCheckResponseSchema);
    return { status: "ok", message: "Connected: the token can read this zone's firewall events." };
  } catch (err) {
    return actionError(err);
  }
}

/** The token goes to the API once, inside this request; it is never returned to the browser. */
export async function createProject(_prev: ActionResult, form: FormData): Promise<ActionResult> {
  await requireUser();
  const parsed = createProjectBody(form);
  if (!parsed.ok) return { status: "error", message: parsed.message };
  let id: string;
  try {
    id = (await api.post("/projects", parsed.body, ProjectSchema)).id;
  } catch (err) {
    return actionError(err);
  }
  redirect(`/projects/${id}`);
}
