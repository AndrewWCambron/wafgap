/**
 * A tiny markdown subset for our own documents (PRIVACY.md): headings, paragraphs, lists,
 * tables, **bold**, `code` and [links](url). Pure: parses to data; the page renders React
 * elements from it (never HTML strings). Links are limited to https: and mailto:.
 */

export type Inline = { t: "text"; v: string } | { t: "bold"; v: string } | { t: "code"; v: string } | { t: "link"; v: string; href: string };
export type Block =
  | { t: "heading"; level: 1 | 2 | 3; content: Inline[] }
  | { t: "paragraph"; content: Inline[] }
  | { t: "list"; items: Inline[][] }
  | { t: "table"; head: Inline[][]; rows: Inline[][][] };

const SAFE_HREF = /^(https:\/\/[^\s"'<>]+|mailto:[^\s"'<>]+)$/;
const INLINE = /\*\*([^*]+)\*\*|`([^`]+)`|\[([^\]]+)\]\(([^)\s]+)\)/g;

export function parseInline(text: string): Inline[] {
  const out: Inline[] = [];
  let last = 0;
  for (const m of text.matchAll(INLINE)) {
    if (m.index > last) out.push({ t: "text", v: text.slice(last, m.index) });
    if (m[1] !== undefined) out.push({ t: "bold", v: m[1] });
    else if (m[2] !== undefined) out.push({ t: "code", v: m[2] });
    else if (SAFE_HREF.test(m[4]!)) out.push({ t: "link", v: m[3]!, href: m[4]! });
    else out.push({ t: "text", v: m[3]! }); // unsafe or relative link: keep the text only
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push({ t: "text", v: text.slice(last) });
  return out;
}

const cells = (line: string) => line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => parseInline(c.trim()));

export function parseMarkdown(md: string): Block[] {
  const lines = md.replace(/\r\n?/g, "\n").split("\n");
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    if (line.trim() === "") {
      i++;
      continue;
    }
    const h = /^(#{1,3}) (.*)$/.exec(line);
    if (h) {
      blocks.push({ t: "heading", level: h[1]!.length as 1 | 2 | 3, content: parseInline(h[2]!) });
      i++;
    } else if (line.startsWith("- ")) {
      const items: Inline[][] = [];
      while (i < lines.length && lines[i]!.startsWith("- ")) items.push(parseInline(lines[i++]!.slice(2)));
      blocks.push({ t: "list", items });
    } else if (line.startsWith("|")) {
      const rows: string[] = [];
      while (i < lines.length && lines[i]!.startsWith("|")) rows.push(lines[i++]!);
      const [head, , ...body] = rows; // the second row is the |---| separator
      blocks.push({ t: "table", head: cells(head!), rows: body.map(cells) });
    } else {
      const para: string[] = [];
      while (i < lines.length && lines[i]!.trim() !== "" && !/^(#{1,3} |- |\|)/.test(lines[i]!)) para.push(lines[i++]!);
      blocks.push({ t: "paragraph", content: parseInline(para.join(" ")) });
    }
  }
  return blocks;
}
