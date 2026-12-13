import { SignInButton } from "@clerk/nextjs";
import { auth } from "@clerk/nextjs/server";
import { redirect } from "next/navigation";
import { Suspense } from "react";

export default function Home() {
  return (
    <Suspense>
      <Landing />
    </Suspense>
  );
}

async function Landing() {
  const { userId } = await auth();
  if (userId) redirect("/projects");
  return (
    <section className="max-w-2xl space-y-4 py-12">
      <h1 className="text-3xl font-semibold tracking-tight">Which endpoints are only safe because of your WAF?</h1>
      <p className="text-zinc-600">
        WAFGap reads the attacks Cloudflare blocked, finds the route each one targeted in your GitHub repo, and tells you
        whether that code would have handled it without the WAF.
      </p>
      <SignInButton>
        <button className="rounded bg-zinc-900 px-4 py-2 text-sm text-white hover:bg-zinc-700">Sign in</button>
      </SignInButton>
    </section>
  );
}
