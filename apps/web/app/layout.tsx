import { ClerkProvider, Show, SignInButton, UserButton } from "@clerk/nextjs";
import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import { headers } from "next/headers";
import Link from "next/link";
import { Suspense } from "react";
import { AFTER_SIGN_OUT_PATH, SIGN_IN_PATH, SIGN_UP_PATH } from "../lib/auth-paths";
import "./globals.css";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  // Makes the og:image URL (app/opengraph-image.tsx) absolute in link previews.
  metadataBase: new URL("https://app.wafgap.com"),
  title: "WAFGap",
  twitter: { card: "summary_large_image" },
  description: "Find the endpoints that are only safe because your WAF blocks attacks.",
};

/** Clerk's strict CSP: the proxy sets a per-request nonce, read here inside Suspense. */
export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <Suspense>
      <Document>{children}</Document>
    </Suspense>
  );
}

async function Document({ children }: { children: React.ReactNode }) {
  const nonce = (await headers()).get("x-nonce") ?? undefined;
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}>
      <body className="min-h-full flex flex-col bg-zinc-50 text-zinc-900">
        <ClerkProvider
          nonce={nonce}
          dynamic
          signInUrl={SIGN_IN_PATH}
          signUpUrl={SIGN_UP_PATH}
          afterSignOutUrl={AFTER_SIGN_OUT_PATH}
        >
          <header className="border-b border-zinc-200 bg-white">
            <nav className="mx-auto flex max-w-6xl items-center gap-6 px-6 py-3">
              <Link href="/" className="font-semibold tracking-tight">
                WAFGap
              </Link>
              <Show when="signed-in">
                <Link href="/projects" className="text-sm text-zinc-600 hover:text-zinc-900">
                  Projects
                </Link>
                <Link href="/github" className="text-sm text-zinc-600 hover:text-zinc-900">
                  GitHub
                </Link>
                <Link href="/account" className="text-sm text-zinc-600 hover:text-zinc-900">
                  Account
                </Link>
              </Show>
              <div className="ml-auto">
                <Show when="signed-out">
                  <SignInButton />
                </Show>
                <Show when="signed-in">
                  <UserButton />
                </Show>
              </div>
            </nav>
          </header>
          <main className="mx-auto w-full max-w-6xl flex-1 px-6 py-8">{children}</main>
        </ClerkProvider>
      </body>
    </html>
  );
}
