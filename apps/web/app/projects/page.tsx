import { BillingSummarySchema, ProjectListSchema } from "@wafgap/shared";
import Link from "next/link";
import { Suspense } from "react";
import { api } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { formatDate } from "@/lib/format";
import { ErrorNote, Loading } from "../components";

export default function ProjectsPage() {
  return (
    <section className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold tracking-tight">Projects</h1>
        <Link href="/projects/new" className="rounded bg-zinc-900 px-4 py-2 text-sm text-white hover:bg-zinc-700">
          New project
        </Link>
      </div>
      <Suspense fallback={<Loading />}>
        <ProjectList />
      </Suspense>
    </section>
  );
}

async function ProjectList() {
  await requireUser();
  let projects, billing;
  try {
    const [list, b] = await Promise.all([api.get("/projects", ProjectListSchema), api.get("/billing", BillingSummarySchema)]);
    projects = list.items;
    billing = b;
  } catch (err) {
    return <ErrorNote error={err} />;
  }
  const paused = new Set(billing.projects.paused);
  if (projects.length === 0) {
    return (
      <div className="rounded border border-dashed border-zinc-300 bg-white p-8 text-sm text-zinc-600">
        <p>No projects yet.</p>
        <p className="mt-2">
          <Link href="/projects/new" className="underline">Create one</Link>: you&apos;ll need the GitHub App installed on
          the repository and a Cloudflare API token with Zone → Analytics → Read.
        </p>
      </div>
    );
  }
  return (
    <div className="space-y-4">
      {paused.size > 0 && (
        <p role="status" className="rounded border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
          Your account covers {billing.projects.limit} project{billing.projects.limit === 1 ? "" : "s"}, so{" "}
          {paused.size} {paused.size === 1 ? "is" : "are"} paused: not polled or scanned. Their data stays.{" "}
          {billing.checkoutAvailable ? (
            <>
              <Link href="/account" className="underline">
                Upgrade to Pro
              </Link>{" "}
              or delete a project to resume.
            </>
          ) : (
            "Delete a project to resume."
          )}
        </p>
      )}
      <table className="w-full border-collapse bg-white text-sm">
        <thead>
          <tr className="border-b border-zinc-200 text-left text-zinc-500">
            <th className="px-3 py-2 font-medium">Name</th>
            <th className="px-3 py-2 font-medium">Repository</th>
            <th className="px-3 py-2 font-medium">Hostnames</th>
            <th className="px-3 py-2 font-medium">Polling</th>
            <th className="px-3 py-2 font-medium">Last polled</th>
          </tr>
        </thead>
        <tbody>
          {projects.map((p) => (
            <tr key={p.id} className="border-b border-zinc-100">
              <td className="px-3 py-2 font-medium">
                <Link href={`/projects/${p.id}`} className="hover:underline">{p.name}</Link>
              </td>
              <td className="px-3 py-2 font-mono text-xs">{p.githubRepo}</td>
              <td className="px-3 py-2 font-mono text-xs">{p.hostnames.join(", ")}</td>
              <td className="px-3 py-2">{paused.has(p.id) ? "paused (plan limit)" : p.pollEnabled ? "on" : "paused"}</td>
              <td className="px-3 py-2 text-zinc-600">{formatDate(p.lastPolledAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
