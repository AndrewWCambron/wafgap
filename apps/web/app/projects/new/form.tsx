"use client";

import { startTransition, useActionState, useRef } from "react";
import { IDLE } from "@/lib/forms";
import { inputClass, labelClass, primaryButton, ResultNote, secondaryButton } from "../../form-ui";
import { createProject, testConnection } from "./actions";

/**
 * The Cloudflare token stays in the (uncontrolled) input: it is read from the form only when an
 * action is sent and never kept in React state. Actions are dispatched by hand so a test or a
 * failed submit doesn't reset what the user typed.
 */
export function NewProjectForm({ installationId, repos }: { installationId: number; repos: Array<{ fullName: string; defaultBranch: string; private: boolean }> }) {
  const formRef = useRef<HTMLFormElement>(null);
  const [checkResult, check, checking] = useActionState(testConnection, IDLE);
  const [createResult, create, creating] = useActionState(createProject, IDLE);

  return (
    <form
      ref={formRef}
      className="max-w-2xl space-y-5"
      onSubmit={(e) => {
        e.preventDefault();
        const data = new FormData(e.currentTarget);
        startTransition(() => create(data));
      }}
    >
      <input type="hidden" name="installationId" value={installationId} />
      <label className={labelClass}>
        <span className="font-medium">Project name</span>
        <input name="name" required maxLength={100} className={inputClass} placeholder="Shop" />
      </label>
      <label className={labelClass}>
        <span className="font-medium">Repository</span>
        <select name="repo" required className={inputClass} defaultValue="">
          <option value="" disabled>
            Choose a repository
          </option>
          {repos.map((r) => (
            <option key={r.fullName} value={r.fullName}>
              {r.fullName} ({r.defaultBranch}){r.private ? " · private" : ""}
            </option>
          ))}
        </select>
      </label>

      <fieldset className="space-y-4 rounded border border-zinc-200 bg-white p-4">
        <legend className="px-1 text-sm font-medium">Cloudflare</legend>
        <label className={labelClass}>
          <span>Zone ID</span>
          <input name="zoneId" required pattern="[0-9a-fA-F]{32}" className={`${inputClass} font-mono`} placeholder="32 hex characters (Overview page of the zone)" />
        </label>
        <label className={labelClass}>
          <span>API token</span>
          <input name="apiToken" type="password" required autoComplete="off" spellCheck={false} className={`${inputClass} font-mono`} placeholder="Zone → Analytics → Read, for this zone only" />
          <span className="block text-xs text-zinc-500">Stored encrypted. It is never shown again.</span>
        </label>
        <div className="flex items-center gap-3">
          <button
            type="button"
            className={secondaryButton}
            disabled={checking}
            onClick={() => {
              if (!formRef.current) return;
              const data = new FormData(formRef.current);
              startTransition(() => check(data));
            }}
          >
            {checking ? "Testing…" : "Test connection"}
          </button>
          <ResultNote result={checkResult} />
        </div>
      </fieldset>

      <label className={labelClass}>
        <span className="font-medium">Hostnames</span>
        <textarea name="hostnames" required rows={3} className={`${inputClass} font-mono`} placeholder={"app.example.com\napi.example.com"} />
        <span className="block text-xs text-zinc-500">
          The hostnames in this zone that this repository serves, one per line (up to 20). Events for other hostnames are ignored.
        </span>
      </label>

      <div className="flex items-center gap-3">
        <button type="submit" className={primaryButton} disabled={creating}>
          {creating ? "Creating…" : "Create project"}
        </button>
        <ResultNote result={createResult} />
      </div>
    </form>
  );
}
