import type { ActionResult } from "@/lib/forms";

export function ResultNote({ result }: { result: ActionResult }) {
  if (result.status === "idle") return null;
  const ok = result.status === "ok";
  return (
    <p role={ok ? "status" : "alert"} className={`text-sm ${ok ? "text-green-700" : "text-red-700"}`}>
      {result.message}
    </p>
  );
}

export const inputClass = "w-full rounded border border-zinc-300 bg-white px-3 py-2 text-sm focus:border-zinc-500 focus:outline-none";
export const labelClass = "block space-y-1 text-sm";
export const primaryButton = "rounded bg-zinc-900 px-4 py-2 text-sm text-white hover:bg-zinc-700 disabled:opacity-50";
export const secondaryButton = "rounded border border-zinc-300 bg-white px-4 py-2 text-sm hover:bg-zinc-100 disabled:opacity-50";
