import { clerkMiddleware } from "@clerk/nextjs/server";

/**
 * Clerk on every request, plus a strict CSP: a fresh nonce per request with 'strict-dynamic'
 * (Clerk adds the hosts it needs). Pages protect themselves with requireUser() (lib/auth.ts);
 * the API also checks the session token on every call.
 */
export default clerkMiddleware({
  contentSecurityPolicy: {
    strict: true,
    directives: {
      "frame-ancestors": ["'none'"],
      "form-action": ["'self'"],
      "base-uri": ["'self'"],
      "object-src": ["'none'"],
    },
  },
});

export const config = {
  matcher: [
    "/((?!_next|[^?]*\\.(?:html?|css|js(?!on)|jpe?g|webp|png|gif|svg|ttf|woff2?|ico|csv|docx?|xlsx?|zip|webmanifest)).*)",
    "/(api|trpc)(.*)",
  ],
};
