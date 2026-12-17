"use client";

import { useActionState } from "react";
import { IDLE } from "@/lib/forms";
import { ResultNote, secondaryButton } from "../form-ui";
import { setEmailDigest } from "./actions";

/** One button that flips the setting; the page re-renders with the saved value. */
export function EmailDigestForm({ enabled }: { enabled: boolean }) {
  const [result, action, pending] = useActionState(setEmailDigest, IDLE);
  return (
    <form action={action} className="space-y-2">
      <input type="hidden" name="emailDigest" value={enabled ? "off" : "on"} />
      <p className="text-sm">
        Status: <strong>{enabled ? "on" : "off"}</strong>
      </p>
      <button type="submit" className={secondaryButton} disabled={pending}>
        {enabled ? "Turn off the weekly email" : "Turn on the weekly email"}
      </button>
      <ResultNote result={result} />
    </form>
  );
}
