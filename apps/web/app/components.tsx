import { ApiError } from "@/lib/api-errors";

/** Shows an API error's safe message. Anything else is rethrown to Next's error boundary. */
export function ErrorNote({ error }: { error: unknown }) {
  if (!(error instanceof ApiError)) throw error;
  return (
    <p role="alert" className="rounded border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
      {error.message}
    </p>
  );
}

export function Loading() {
  return <p className="text-sm text-zinc-500">Loading…</p>;
}
