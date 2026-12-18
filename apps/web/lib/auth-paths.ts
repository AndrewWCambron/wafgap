/**
 * Where Clerk sends people to sign in, sign up and after signing out. Set in code (middleware and
 * <ClerkProvider>) rather than the Clerk Dashboard's Paths page, which Clerk is deprecating and
 * which isn't copied between instances: these hold for development and production alike.
 */
export const SIGN_IN_PATH = "/sign-in";
export const SIGN_UP_PATH = "/sign-up";
export const AFTER_SIGN_OUT_PATH = "/";
