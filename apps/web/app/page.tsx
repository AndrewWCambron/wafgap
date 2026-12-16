import { auth } from "@clerk/nextjs/server";
import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import { Access, DemoVideo, Faq, Hero, HowItWorks, LandingFooter } from "./landing/sections";

export const metadata: Metadata = {
  title: "WAFGap: find the endpoints only your WAF is protecting",
  description:
    "WAFGap reads the attacks Cloudflare blocked, finds the route each one targeted in your GitHub repo, and checks whether the code would have stopped it without the WAF.",
  openGraph: {
    title: "WAFGap",
    description: "Which of your endpoints are only safe because of your WAF?",
    type: "website",
  },
};

export default function Home() {
  return (
    <Suspense>
      <Landing />
    </Suspense>
  );
}

async function Landing() {
  const { userId } = await auth();
  if (userId) redirect("/projects");
  return (
    <>
      <Hero />
      <DemoVideo />
      <HowItWorks />
      <Access />
      <Faq />
      <LandingFooter />
    </>
  );
}
