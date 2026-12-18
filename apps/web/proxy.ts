import { clerkMiddleware } from "@clerk/nextjs/server";
import { SIGN_IN_PATH, SIGN_UP_PATH } from "./lib/auth-paths";

/**
 * Clerk on every request, plus a strict CSP: a fresh nonce per request with 'strict-dynamic'
 * (Clerk adds the hosts it needs). Pages protect themselves with requireUser() (lib/auth.ts);
 * the API also checks the session token on every call.
 */
export default clerkMiddleware({
  // Redirects from auth.protect() go to our own pages, not Clerk's Account Portal.
  signInUrl: SIGN_IN_PATH,
  signUpUrl: SIGN_UP_PATH,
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
