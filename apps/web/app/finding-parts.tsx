/** Parts of a finding shared by the dashboard and the public demo, so the demo shows what users get. */

export function InjectionWarning() {
  return (
    <p role="alert" className="max-w-3xl rounded border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
      Possible prompt injection: the attack data or the code contains text that looks like instructions to the model. Treat this verdict with suspicion and check the code yourself.
    </p>
  );
}

/** LLM output: plain text, never HTML or markdown. */
export function AnalysisText({ reasoning, suggestedFix }: { reasoning: string | null; suggestedFix: string | null }) {
  return (
    <>
      <p className="whitespace-pre-wrap text-sm">{reasoning}</p>
      {suggestedFix && (
        <div className="space-y-1">
          <h3 className="text-sm font-medium">Suggested fix</h3>
          <p className="whitespace-pre-wrap text-sm">{suggestedFix}</p>
        </div>
      )}
    </>
  );
}
