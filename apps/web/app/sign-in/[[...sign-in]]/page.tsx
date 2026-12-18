import { SignIn } from "@clerk/nextjs";
import { Suspense } from "react";
import { LegalConsent } from "../../legal-consent";

export default function SignInPage() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-4">
      <Suspense>
        <SignIn />
      </Suspense>
      <LegalConsent />
    </div>
  );
}
