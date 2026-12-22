import Link from "next/link";

/** Shown under Clerk's sign-up and sign-in forms: continuing with either can create an account. */
export function LegalConsent() {
  return (
    <p className="max-w-sm text-center text-xs text-zinc-500">
      By continuing, you confirm you&apos;re at least 18, agree to the{" "}
      <Link href="/terms" className="underline hover:text-zinc-900">
        Terms of service
      </Link>{" "}
      and acknowledge the{" "}
      <Link href="/privacy" className="underline hover:text-zinc-900">
        Privacy policy
      </Link>
      .
    </p>
  );
}
