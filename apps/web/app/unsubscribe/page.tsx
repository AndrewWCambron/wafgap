import { EmailUnsubscribeQuerySchema } from "@wafgap/shared";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { Loading } from "../components";
import { UnsubscribeForm } from "./form";

export const metadata: Metadata = { title: "Unsubscribe · WAFGap", robots: { index: false } };

/**
 * The footer link of the weekly email. Public (no sign-in). Opening it changes nothing: mail
 * scanners follow links, so unsubscribing takes the button (a POST). Email clients that support
 * one-click unsubscribe call the API directly (List-Unsubscribe-Post).
 */
export default function UnsubscribePage(props: PageProps<"/unsubscribe">) {
  return (
    <section className="max-w-xl space-y-4">
      <h1 className="text-2xl font-semibold tracking-tight">Unsubscribe from the weekly email</h1>
      <Suspense fallback={<Loading />}>
        <Body searchParams={props.searchParams} />
      </Suspense>
    </section>
  );
}

async function Body({ searchParams }: { searchParams: PageProps<"/unsubscribe">["searchParams"] }) {
  const sp = await searchParams;
  const q = EmailUnsubscribeQuerySchema.safeParse({ u: sp.u, t: sp.t });
  if (!q.success) {
    return (
      <p className="text-sm text-zinc-600">
        This link is incomplete. Open it from the email again, or turn the email off in your{" "}
        <Link href="/account" className="underline">
          account settings
        </Link>
        .
      </p>
    );
  }
  return (
    <>
      <p className="text-sm text-zinc-600">
        You&apos;ll stop getting the WAFGap weekly digest email. Nothing else changes: your projects keep running, and you can turn the email back on in
        your{" "}
        <Link href="/account" className="underline">
          account settings
        </Link>
        .
      </p>
      <UnsubscribeForm u={q.data.u} t={q.data.t} />
    </>
  );
}
