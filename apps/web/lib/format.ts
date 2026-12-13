/** Server-rendered dates in UTC, so the output doesn't depend on where the server runs. */
const fmt = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

export function formatDate(iso: string | null): string {
  return iso ? `${fmt.format(new Date(iso))} UTC` : "never";
}
