import type { Metadata } from "next";
import { TERMS_MD } from "@/content/terms";
import { MarkdownDocument } from "../markdown-document";

export const metadata: Metadata = {
  title: "Terms of service · WAFGap",
  description: "The terms for using the hosted WAFGap service.",
};

/** Public and static: the same text as /TERMS.md in the repository. */
export default function TermsPage() {
  return <MarkdownDocument md={TERMS_MD} />;
}
