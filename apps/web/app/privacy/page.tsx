import type { Metadata } from "next";
import { PRIVACY_MD } from "@/content/privacy";
import { MarkdownDocument } from "../markdown-document";

export const metadata: Metadata = {
  title: "Privacy policy · WAFGap",
  description: "What WAFGap stores, where it goes, how long it's kept, and how to delete it.",
};

/** Public and static: the same text as /PRIVACY.md in the repository. */
export default function PrivacyPage() {
  return <MarkdownDocument md={PRIVACY_MD} />;
}
