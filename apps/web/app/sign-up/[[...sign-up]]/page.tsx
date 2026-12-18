import { SignUp } from "@clerk/nextjs";
import { Suspense } from "react";
import { LegalConsent } from "../../legal-consent";

export default function SignUpPage() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-4">
      <Suspense>
        <SignUp />
      </Suspense>
      <LegalConsent />
    </div>
  );
}
