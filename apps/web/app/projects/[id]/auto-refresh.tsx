"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

const EVERY_MS = 5_000;
const MAX_REFRESHES = 36; // 3 minutes, so a forgotten tab doesn't poll forever

/** Re-renders the server page while a scan is in progress. Render it only then: unmounting stops it. */
export function AutoRefresh() {
  const router = useRouter();
  useEffect(() => {
    let n = 0;
    const timer = setInterval(() => {
      if (++n >= MAX_REFRESHES) clearInterval(timer);
      if (document.visibilityState === "visible") router.refresh();
    }, EVERY_MS);
    return () => clearInterval(timer);
  }, [router]);
  return null;
}
