"use client";

import { useActionState } from "react";
import type { FindingStatus } from "@wafgap/shared";
import { IDLE } from "@/lib/forms";
import { STATUS_LABELS } from "@/lib/verdicts";
import { inputClass, ResultNote, secondaryButton } from "../../../form-ui";
import { setFindingStatus } from "./actions";

export function StatusForm({ projectId, findingId, status }: { projectId: string; findingId: string; status: FindingStatus }) {
  const [result, action, pending] = useActionState(setFindingStatus.bind(null, projectId, findingId), IDLE);
  return (
    <form action={action} className="flex items-center gap-3">
      <select name="status" defaultValue={status} className={`${inputClass} max-w-48`}>
        {Object.entries(STATUS_LABELS).map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>
      <button className={secondaryButton} disabled={pending}>
        {pending ? "Saving…" : "Update status"}
      </button>
      <ResultNote result={result} />
    </form>
  );
}
