import "server-only";
import { auth } from "@clerk/nextjs/server";

/** Every page, route handler and server action that shows or changes data calls this first. */
export async function requireUser(): Promise<void> {
  await auth.protect();
}
