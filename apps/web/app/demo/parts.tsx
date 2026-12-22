import Link from "next/link";
import { formatDate } from "@/lib/format";
import { DEMO_GENERATED_AT } from "@/lib/demo";

export function DemoNote() {
  return (
    <p className="max-w-3xl rounded border border-zinc-200 bg-white px-4 py-3 text-sm text-zinc-700">
      <strong className="font-medium text-zinc-900">Saved example.</strong> These are real WAFGap analyses of a small test app that we made vulnerable on purpose, saved on{" "}
      {formatDate(DEMO_GENERATED_AT)}. The attacks are test inputs, not live traffic.
    </p>
  );
}

export function DemoSignUp() {
  return (
    <div className="flex flex-wrap items-center gap-3 border-t border-zinc-200 pt-6">
      <Link href="/sign-up" className="rounded bg-zinc-900 px-4 py-2 text-sm font-medium text-white hover:bg-zinc-700">
        Check your own app
      </Link>
      <span className="text-sm text-zinc-600">Free for one project. Express or Next.js, behind Cloudflare, on GitHub.</span>
    </div>
  );
}
