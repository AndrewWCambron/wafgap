"use client";

import { useClerk } from "@clerk/nextjs";
import { useActionState, useEffect } from "react";
import { DELETE_ACCOUNT_PHRASE, IDLE } from "@/lib/forms";
import { inputClass, ResultNote } from "../form-ui";
import { deleteAccount } from "./actions";

export function DeleteAccountForm() {
  const [result, action, pending] = useActionState(deleteAccount, IDLE);
  const { signOut } = useClerk();
  useEffect(() => {
    // Clear the session right away: a still-valid token would otherwise re-create an empty account.
    if (result.status === "ok") void signOut({ redirectUrl: "/" });
  }, [result.status, signOut]);
  return (
    <form action={action} className="max-w-xl space-y-3">
      <label className="block space-y-1 text-sm">
        <span>
          Type <strong>{DELETE_ACCOUNT_PHRASE}</strong> to confirm
        </span>
        <input name="confirm" autoComplete="off" className={inputClass} disabled={pending || result.status === "ok"} />
      </label>
      <button className="rounded bg-red-700 px-4 py-2 text-sm text-white hover:bg-red-600 disabled:opacity-50" disabled={pending || result.status === "ok"}>
        {pending ? "Deleting…" : "Delete my account"}
      </button>
      <ResultNote result={result} />
    </form>
  );
}
