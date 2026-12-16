"use client";

import { useActionState } from "react";
import type { ProjectDto } from "@wafgap/shared";
import { IDLE } from "@/lib/forms";
import { inputClass, labelClass, primaryButton, ResultNote, secondaryButton } from "../../form-ui";
import { deleteProject, scanNow, updateSettings } from "./actions";

export function ScanNow({ projectId }: { projectId: string }) {
  const [result, action, pending] = useActionState(scanNow.bind(null, projectId), IDLE);
  return (
    <form action={action} className="flex items-center gap-3">
      <button className={primaryButton} disabled={pending}>
        {pending ? "Queueing…" : "Scan now"}
      </button>
      <ResultNote result={result} />
    </form>
  );
}

export function Settings({ project }: { project: ProjectDto }) {
  const [result, action, pending] = useActionState(updateSettings.bind(null, project.id), IDLE);
  return (
    <form action={action} className="max-w-xl space-y-4">
      <label className={labelClass}>
        <span className="font-medium">Name</span>
        <input name="name" defaultValue={project.name} required maxLength={100} className={inputClass} />
      </label>
      <input type="hidden" name="pollEnabledShown" value="1" />
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" name="pollEnabled" defaultChecked={project.pollEnabled} />
        Poll Cloudflare for new events
      </label>
      <input type="hidden" name="githubIssuesEnabledShown" value="1" />
      <label className="flex items-start gap-2 text-sm">
        <input type="checkbox" name="githubIssuesEnabled" defaultChecked={project.githubIssuesEnabled} className="mt-1" />
        <span>
          Open a GitHub Issue for each likely exposed finding
          <span className="block text-xs text-zinc-500">
            Private repositories only: on a public repository the issue would publish the weakness. Issues close when you triage the finding. Also posts a weekly digest to one issue, every Monday: subscribe to it on GitHub to get it by email.
          </span>
        </span>
      </label>
      <label className={labelClass}>
        <span className="font-medium">Slack webhook</span>
        <input name="slackWebhookUrl" type="url" autoComplete="off" className={inputClass} placeholder={project.slackWebhookConfigured ? "Configured (enter a new URL to replace it)" : "https://hooks.slack.com/services/…"} />
        <span className="block text-xs text-zinc-500">One message when a finding becomes likely exposed (again after it was triaged or handled). Write-only: the URL is never shown again.</span>
      </label>
      {project.slackWebhookConfigured && (
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" name="removeSlack" /> Remove the Slack webhook
        </label>
      )}
      <div className="flex items-center gap-3">
        <button className={secondaryButton} disabled={pending}>
          {pending ? "Saving…" : "Save"}
        </button>
        <ResultNote result={result} />
      </div>
    </form>
  );
}

export function DeleteProject({ projectId }: { projectId: string }) {
  const [result, action, pending] = useActionState(deleteProject.bind(null, projectId), IDLE);
  return (
    <form action={action} className="max-w-xl space-y-3">
      <p className="text-sm text-zinc-600">Deletes the project with its events, findings, scans and stored token. This can&apos;t be undone.</p>
      <div className="flex items-center gap-3">
        <input name="confirm" placeholder='Type "delete"' autoComplete="off" className={`${inputClass} max-w-40`} />
        <button className="rounded bg-red-700 px-4 py-2 text-sm text-white hover:bg-red-600 disabled:opacity-50" disabled={pending}>
          {pending ? "Deleting…" : "Delete project"}
        </button>
      </div>
      <ResultNote result={result} />
    </form>
  );
}
