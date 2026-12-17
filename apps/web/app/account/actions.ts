"use server";

import { auth, clerkClient } from "@clerk/nextjs/server";
import { MeSettingsSchema } from "@wafgap/shared";
import { revalidatePath } from "next/cache";
import { actionError } from "@/lib/actions";
import { api } from "@/lib/api";
import { DELETE_ACCOUNT_PHRASE, isDeleteAccountConfirmed, type ActionResult } from "@/lib/forms";

/**
 * Deletes the signed-in user's account: first our data (DELETE /me cascades to every project,
 * token, event and finding), then the Clerk user. The client signs out afterwards, so a session
 * token still valid for a minute can't re-create an empty account. The user id comes only from
 * the session; nothing in the form names whom to delete.
 */
export async function deleteAccount(_prev: ActionResult, form: FormData): Promise<ActionResult> {
  const { userId } = await auth.protect();
  if (!isDeleteAccountConfirmed(form)) return { status: "error", message: `Type "${DELETE_ACCOUNT_PHRASE}" to confirm.` };
  try {
    await api.delete("/me");
  } catch (err) {
    return actionError(err);
  }
  try {
    await (await clerkClient()).users.deleteUser(userId);
  } catch {
    // Our data is already gone; the sign-in can be removed by retrying.
    console.error("account deletion: Clerk user not deleted");
    return { status: "error", message: "Your WAFGap data was deleted, but your sign-in wasn't. Try again to finish." };
  }
  return { status: "ok", message: "Your account was deleted." };
}

/** Weekly digest email on or off (PATCH /me/settings). The caller's own setting only. */
export async function setEmailDigest(_prev: ActionResult, form: FormData): Promise<ActionResult> {
  await auth.protect();
  const on = form.get("emailDigest") === "on";
  try {
    await api.patch("/me/settings", { emailDigest: on }, MeSettingsSchema);
  } catch (err) {
    return actionError(err);
  }
  revalidatePath("/account");
  return { status: "ok", message: on ? "The weekly email is on." : "The weekly email is off." };
}
