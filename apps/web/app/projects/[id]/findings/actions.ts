"use server";

import { FindingSchema, FindingStatusSchema } from "@wafgap/shared";
import { refresh } from "next/cache";
import { actionError } from "@/lib/actions";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { isUuid, type ActionResult } from "@/lib/forms";

/** Bound ids can be tampered with on the client: both are checked, and the API scopes them. */
export async function setFindingStatus(projectId: string, findingId: string, _prev: ActionResult, form: FormData): Promise<ActionResult> {
  await requireUser();
  if (!isUuid(projectId) || !isUuid(findingId)) return { status: "error", message: "Unknown finding." };
  const status = FindingStatusSchema.safeParse(form.get("status"));
  if (!status.success) return { status: "error", message: "Choose a status." };
  try {
    await api.patch(`/projects/${projectId}/findings/${findingId}`, { status: status.data }, FindingSchema);
  } catch (err) {
    return actionError(err);
  }
  refresh();
  return { status: "ok", message: "Saved." };
}
