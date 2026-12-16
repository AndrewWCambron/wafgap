import type { Metadata } from "next";
import { Fragment } from "react";
import { PRIVACY_MD } from "@/content/privacy";
import { parseMarkdown, type Inline } from "@/lib/markdown";

export const metadata: Metadata = {
  title: "Privacy policy · WAFGap",
  description: "What WAFGap stores, where it goes, how long it's kept, and how to delete it.",
};

/** Public and static: the same text as /PRIVACY.md in the repository. */
export default function PrivacyPage() {
  return (
    <article className="max-w-3xl space-y-4 pb-12 text-sm leading-6 text-zinc-700">
      {parseMarkdown(PRIVACY_MD).map((b, i) => {
        if (b.t === "heading") {
          const Tag = (["h1", "h2", "h3"] as const)[b.level - 1]!;
          const size = b.level === 1 ? "text-3xl pb-2" : b.level === 2 ? "text-xl pt-6" : "text-lg pt-2";
          return (
            <Tag key={i} className={`font-semibold tracking-tight text-zinc-900 ${size}`}>
              <Inlines items={b.content} />
            </Tag>
          );
        }
        if (b.t === "paragraph")
          return (
            <p key={i}>
              <Inlines items={b.content} />
            </p>
          );
        if (b.t === "list")
          return (
            <ul key={i} className="list-disc space-y-1 pl-5">
              {b.items.map((it, j) => (
                <li key={j}>
                  <Inlines items={it} />
                </li>
              ))}
            </ul>
          );
        return (
          <div key={i} className="overflow-x-auto">
            <table className="w-full border-collapse bg-white text-left ring-1 ring-zinc-200">
              <thead>
                <tr>
                  {b.head.map((c, j) => (
                    <th key={j} className="border-b border-zinc-200 px-3 py-2 font-medium text-zinc-900">
                      <Inlines items={c} />
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {b.rows.map((r, j) => (
                  <tr key={j} className="align-top">
                    {r.map((c, k) => (
                      <td key={k} className="border-b border-zinc-100 px-3 py-2">
                        <Inlines items={c} />
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
      })}
    </article>
  );
}

function Inlines({ items }: { items: Inline[] }) {
  return items.map((x, i) => {
    if (x.t === "bold") return <strong key={i} className="font-semibold text-zinc-900">{x.v}</strong>;
    if (x.t === "code") return <code key={i} className="font-mono text-xs">{x.v}</code>;
    if (x.t === "link")
      return (
        <a key={i} href={x.href} className="underline" {...(x.href.startsWith("https:") ? { target: "_blank", rel: "noopener noreferrer" } : {})}>
          {x.v}
        </a>
      );
    return <Fragment key={i}>{x.v}</Fragment>;
  });
}
