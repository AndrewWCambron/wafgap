import "server-only";
import { ApiError } from "./api-errors";
import { formatWait, type ActionResult } from "./forms";

/** Server action errors → a message for the form. API messages are safe; anything else is generic. */
export function actionError(err: unknown): ActionResult {
  if (err instanceof ApiError) {
    if (err.code === "rate_limited") return { status: "error", message: `${err.message} Try again in ${formatWait(err.retryAfter)}.` };
    return { status: "error", message: err.message };
  }
  // redirect()/notFound() are control flow, not errors.
  if (err && typeof err === "object" && "digest" in err && typeof (err as { digest: unknown }).digest === "string" && /^NEXT_/.test((err as { digest: string }).digest)) throw err;
  console.error("server action failed:", err instanceof Error ? err.name : "error");
  return { status: "error", message: "Something went wrong. Try again." };
}
