"use server";

import { ProjectSchema, ScanSchema } from "@wafgap/shared";
import { refresh } from "next/cache";
import { redirect } from "next/navigation";
import { actionError } from "@/lib/actions";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { isUuid, updateProjectBody, type ActionResult } from "@/lib/forms";

// projectId is bound on the client and can be tampered with: it is checked here, and the API
// only acts on the signed-in user's own projects.
const bad: ActionResult = { status: "error", message: "Unknown project." };

export async function scanNow(projectId: string, _prev: ActionResult, _form: FormData): Promise<ActionResult> {
  await requireUser();
  if (!isUuid(projectId)) return bad;
  try {
    await api.post(`/projects/${projectId}/scans`, {}, ScanSchema);
  } catch (err) {
    return actionError(err);
  }
  refresh();
  return { status: "ok", message: "Scan queued." };
}

export async function updateSettings(projectId: string, _prev: ActionResult, form: FormData): Promise<ActionResult> {
  await requireUser();
  if (!isUuid(projectId)) return bad;
  const parsed = updateProjectBody(form);
  if (!parsed.ok) return { status: "error", message: parsed.message };
  try {
    await api.patch(`/projects/${projectId}`, parsed.body, ProjectSchema);
  } catch (err) {
    return actionError(err);
  }
  refresh();
  return { status: "ok", message: "Saved." };
}

export async function deleteProject(projectId: string, _prev: ActionResult, form: FormData): Promise<ActionResult> {
  await requireUser();
  if (!isUuid(projectId)) return bad;
  if (form.get("confirm") !== "delete") return { status: "error", message: 'Type "delete" to confirm.' };
  try {
    await api.delete(`/projects/${projectId}`);
  } catch (err) {
    return actionError(err);
  }
  redirect("/projects");
}
