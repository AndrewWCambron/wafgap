"use server";

import { EmailUnsubscribeQuerySchema } from "@wafgap/shared";
import { z } from "zod";
import { api } from "@/lib/api";
import type { ActionResult } from "@/lib/forms";

/**
 * The button on /unsubscribe: POST /email/unsubscribe without a session. The API checks the
 * link's token (an HMAC of the user id); this only forwards u and t, validated first.
 */
export async function unsubscribe(_prev: ActionResult, form: FormData): Promise<ActionResult> {
  const q = EmailUnsubscribeQuerySchema.safeParse({ u: form.get("u"), t: form.get("t") });
  if (!q.success) return { status: "error", message: "This unsubscribe link isn't valid." };
  try {
    await api.publicPost(`/email/unsubscribe?${new URLSearchParams(q.data).toString()}`, z.object({ ok: z.literal(true) }));
  } catch {
    return { status: "error", message: "This unsubscribe link isn't valid, or the request failed. You can also turn the email off in your account settings." };
  }
  return { status: "ok", message: "You're unsubscribed from the weekly email." };
}
