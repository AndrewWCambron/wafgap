"use client";

import { useActionState } from "react";
import { IDLE } from "@/lib/forms";
import { primaryButton, ResultNote } from "../form-ui";
import { unsubscribe } from "./actions";

export function UnsubscribeForm({ u, t }: { u: string; t: string }) {
  const [result, action, pending] = useActionState(unsubscribe, IDLE);
  if (result.status === "ok") return <ResultNote result={result} />;
  return (
    <form action={action} className="space-y-3">
      <input type="hidden" name="u" value={u} />
      <input type="hidden" name="t" value={t} />
      <button type="submit" className={primaryButton} disabled={pending}>
        Unsubscribe
      </button>
      <ResultNote result={result} />
    </form>
  );
}
