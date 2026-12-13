import { ATTACK_CLASSES, AttackEventPageSchema, ProjectSchema } from "@wafgap/shared";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/api-errors";
import { requireUser } from "@/lib/auth";
import { eventsApiQuery, filterParams, parseEventFilters } from "@/lib/events";
import { formatDate } from "@/lib/format";
import { isUuid } from "@/lib/forms";
import { Untrusted } from "../../../badges";
import { ErrorNote, Loading } from "../../../components";
import { inputClass, secondaryButton } from "../../../form-ui";

type Props = PageProps<"/projects/[id]/events">;

export default function EventsPage(props: Props) {
  return (
    <Suspense fallback={<Loading />}>
      <Body params={props.params} searchParams={props.searchParams} />
    </Suspense>
  );
}

async function Body({ params, searchParams }: { params: Props["params"]; searchParams: Props["searchParams"] }) {
  await requireUser();
  const { id } = await params;
  if (!isUuid(id)) notFound();
  const { filters, cursor } = parseEventFilters(await searchParams);
  const filterQuery = filterParams(filters);
  const filtered = filterQuery.size > 0;

  let project, events;
  try {
    [project, events] = await Promise.all([
      api.get(`/projects/${id}`, ProjectSchema),
      api.get(`/projects/${id}/events?${eventsApiQuery(filters, cursor)}`, AttackEventPageSchema),
    ]);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) notFound();
    return <ErrorNote error={err} />;
  }

  const base = `/projects/${id}/events`;
  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <p className="text-sm text-zinc-500">
          <Link href="/projects" className="hover:underline">Projects</Link> /{" "}
          <Link href={`/projects/${id}`} className="hover:underline">{project.name}</Link> /
        </p>
        <h1 className="text-2xl font-semibold tracking-tight">Blocked requests</h1>
        <p className="max-w-3xl text-sm text-zinc-600">
          Every request the WAF blocked on this project&apos;s hostnames, newest first. Request bodies aren&apos;t available from Cloudflare; the path and query are what it logged. Dates are UTC.
        </p>
      </header>

      <form method="get" className="flex flex-wrap items-end gap-3">
        <label className="space-y-1 text-sm">
          <span className="block text-zinc-500">Exact path</span>
          <input name="path" defaultValue={filters.path ?? ""} placeholder="/api/search" className={`${inputClass} w-64 font-mono`} />
        </label>
        <label className="space-y-1 text-sm">
          <span className="block text-zinc-500">Attack class</span>
          <select name="attackClass" defaultValue={filters.attackClass ?? ""} className={`${inputClass} w-48`}>
            <option value="">Any</option>
            {ATTACK_CLASSES.map((c) => (
              <option key={c} value={c}>{c}</option>
            ))}
          </select>
        </label>
        <label className="space-y-1 text-sm">
          <span className="block text-zinc-500">From</span>
          <input type="date" name="from" defaultValue={filters.from ?? ""} className={inputClass} />
        </label>
        <label className="space-y-1 text-sm">
          <span className="block text-zinc-500">To</span>
          <input type="date" name="to" defaultValue={filters.to ?? ""} className={inputClass} />
        </label>
        <button className={secondaryButton}>Filter</button>
        {filtered && <Link href={base} className="py-2 text-sm underline">Clear</Link>}
      </form>

      {events.items.length === 0 ? (
        <p className="text-sm text-zinc-500">No blocked requests{filtered ? " match these filters" : " yet"}.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse bg-white text-sm">
            <thead>
              <tr className="border-b border-zinc-200 text-left text-zinc-500">
                <th className="px-3 py-2 font-medium">When</th>
                <th className="px-3 py-2 font-medium">Request</th>
                <th className="px-3 py-2 font-medium">Attack</th>
                <th className="px-3 py-2 font-medium">Rule</th>
                <th className="px-3 py-2 font-medium">Route</th>
                <th className="px-3 py-2 font-medium">User agent</th>
                <th className="px-3 py-2 font-medium">Country</th>
              </tr>
            </thead>
            <tbody>
              {events.items.map((e) => (
                <tr key={e.id} className="border-b border-zinc-100 align-top">
                  <td className="px-3 py-2 whitespace-nowrap text-zinc-600">{formatDate(e.occurredAt)}</td>
                  <td className="px-3 py-2">
                    <span className="font-mono text-xs">{e.method ?? "?"}</span>{" "}
                    <Untrusted value={e.host} max={40} />
                    <div><Untrusted value={`${e.path}${e.query ?? ""}`} max={100} /></div>
                    <div className="text-xs text-zinc-500">{e.action} · {e.source}</div>
                  </td>
                  <td className="px-3 py-2">{e.attackClass}</td>
                  <td className="px-3 py-2"><Untrusted value={e.ruleDescription ?? e.ruleId} max={50} /></td>
                  <td className="px-3 py-2">
                    {e.matchedRoute === null ? (
                      <span className="text-xs text-zinc-400">no route matched</span>
                    ) : e.findingId ? (
                      <Link href={`/projects/${id}/findings/${e.findingId}`} className="hover:underline"><Untrusted value={e.matchedRoute} max={40} /></Link>
                    ) : (
                      <Untrusted value={e.matchedRoute} max={40} />
                    )}
                  </td>
                  <td className="px-3 py-2"><Untrusted value={e.userAgent} max={40} /></td>
                  <td className="px-3 py-2">{e.country ?? "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="flex gap-4 text-sm">
        {cursor && <Link href={filtered ? `${base}?${filterQuery}` : base} className="underline">Newest</Link>}
        {events.nextCursor && (
          <Link href={`${base}?${new URLSearchParams({ ...Object.fromEntries(filterQuery), cursor: events.nextCursor })}`} className="underline">
            Older
          </Link>
        )}
      </div>
    </div>
  );
}
