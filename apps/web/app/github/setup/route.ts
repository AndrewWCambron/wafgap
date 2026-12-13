import { GitHubAuthorizeUrlResponseSchema } from "@wafgap/shared";
import { NextResponse } from "next/server";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { isGitHubAuthorizeUrl } from "@/lib/github";

/**
 * GitHub's Setup URL (after install or update). The installation_id GitHub adds can be spoofed,
 * so it is ignored: we start GitHub sign-in, whose callback proves which installations are the
 * user's (DECISIONS #33/#34).
 */
export async function GET() {
  await requireUser();
  const { url } = await api.post("/github/authorize-url", {}, GitHubAuthorizeUrlResponseSchema);
  if (!isGitHubAuthorizeUrl(url)) return new NextResponse("Unexpected sign-in URL.", { status: 502 });
  return NextResponse.redirect(url, 303);
}
