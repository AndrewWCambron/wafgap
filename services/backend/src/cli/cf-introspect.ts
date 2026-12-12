/**
 * Dev-only: verify the Cloudflare GraphQL field names used in @wafgap/cloudflare.
 *
 *   pnpm --filter @wafgap/backend cf:introspect
 *
 * Reads CF_TEST_ZONE_ID and CF_TEST_API_TOKEN from the repo-root .env at runtime.
 * Prints ONLY schema field names/types, error messages and a row count.
 * Never prints the token, the zone id or any event data.
 */
import { fileURLToPath } from 'node:url';
import {
  FIREWALL_EVENTS_QUERY,
  ZONE_SETTINGS_QUERY,
  ZoneSettingsSchema,
  createCloudflareClient,
  firewallEventsVariables,
} from '@wafgap/cloudflare';

const ENDPOINT = 'https://api.cloudflare.com/client/v4/graphql';
const envPath = fileURLToPath(new URL('../../../../.env', import.meta.url));

try {
  process.loadEnvFile(envPath);
} catch {
  console.error('Could not load the repo-root .env file.');
  process.exit(1);
}
const zoneTag = process.env.CF_TEST_ZONE_ID;
const token = process.env.CF_TEST_API_TOKEN;
if (!zoneTag || !token) {
  console.error('CF_TEST_ZONE_ID and CF_TEST_API_TOKEN must be set in .env.');
  process.exit(1);
}

interface GqlResult {
  data?: any;
  errors?: { message: string }[] | null;
}

async function gql(query: string, variables: Record<string, unknown> = {}): Promise<GqlResult> {
  const res = await fetch(ENDPOINT, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ query, variables }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as GqlResult;
}

function typeName(t: any): string {
  if (!t) return '?';
  if (t.kind === 'NON_NULL') return `${typeName(t.ofType)}!`;
  if (t.kind === 'LIST') return `[${typeName(t.ofType)}]`;
  return t.name ?? '?';
}

const TYPE_REF = 'type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }';

async function introspect(name: string, kind: 'fields' | 'inputFields') {
  const r = await gql(`{ __type(name: "${name}") { name ${kind} { name ${TYPE_REF} } } }`);
  if (r.errors?.length) {
    console.log(`  errors: ${r.errors.map((e) => e.message).join(' | ')}`);
    return [];
  }
  const t = r.data?.__type;
  if (!t) {
    console.log(`  type ${name} not found`);
    return [];
  }
  return (t[kind] as any[]).map((f) => ({ name: f.name as string, type: typeName(f.type) }));
}

function printSome(list: { name: string; type: string }[], keep: (n: string) => boolean) {
  for (const f of list.filter((f) => keep(f.name))) console.log(`  ${f.name}: ${f.type}`);
}

// Fields our FIREWALL_EVENTS_QUERY requests.
const QUERY_FIELDS = [...FIREWALL_EVENTS_QUERY.matchAll(/^\s+([a-zA-Z]+)\s*$/gm)].map((m) => m[1]!);

console.log('== ZoneFirewallEventsAdaptive (fields we request) ==');
const fields = await introspect('ZoneFirewallEventsAdaptive', 'fields');
const fieldNames = new Set(fields.map((f) => f.name));
for (const q of QUERY_FIELDS) {
  const f = fields.find((x) => x.name === q);
  console.log(`  ${f ? 'OK     ' : 'MISSING'} ${q}${f ? `: ${f.type}` : ''}`);
}
console.log('== ZoneFirewallEventsAdaptive (other related fields) ==');
printSome(fields, (n) => !QUERY_FIELDS.includes(n) && /host|ray|rule|match|source|description|method/i.test(n));
console.log(`  (${fieldNames.size} fields total)`);

console.log('== ZoneFirewallEventsAdaptiveFilter_InputObject (relevant filters) ==');
const filters = await introspect('ZoneFirewallEventsAdaptiveFilter_InputObject', 'inputFields');
printSome(filters, (n) => /^(clientRequestHTTPHost|source|action|datetime)/.test(n));

console.log('== Live run of ZONE_SETTINGS_QUERY ==');
const settingsRes = await gql(ZONE_SETTINGS_QUERY, { zoneTag });
console.log(`  errors: ${settingsRes.errors?.length ? settingsRes.errors.map((e) => e.message).join(' | ') : 'none'}`);
const parsedSettings = ZoneSettingsSchema.safeParse(
  settingsRes.data?.viewer?.zones?.[0]?.settings?.firewallEventsAdaptive,
);
if (parsedSettings.success) {
  // Plan limits only (seconds / counts); not sensitive.
  for (const [k, v] of Object.entries(parsedSettings.data)) console.log(`  ${k}: ${v}`);
} else {
  console.log(`  ZoneSettingsSchema mismatch: ${parsedSettings.error.issues.map((i) => i.path.join('.')).join(', ')}`);
}

const windowSeconds = parsedSettings.success ? parsedSettings.data.maxDuration : 3600;
console.log(`== Live run of FIREWALL_EVENTS_QUERY (last ${windowSeconds}s, limit 1) ==`);
const until = new Date();
const since = new Date(until.getTime() - windowSeconds * 1000);
const vars = firewallEventsVariables({
  zoneTag,
  since,
  until,
  limit: 1,
  hostnames: ['test.wafgap.com', 'demo.wafgap.com'],
});
const live = await gql(FIREWALL_EVENTS_QUERY, vars);
console.log(`  errors: ${live.errors?.length ? live.errors.map((e) => e.message).join(' | ') : 'none'}`);
const rows = live.data?.viewer?.zones?.[0]?.firewallEventsAdaptive;
console.log(`  rows: ${Array.isArray(rows) ? rows.length : 'n/a'}`);

console.log('== createCloudflareClient smoke test (whole retention window) ==');
const client = createCloudflareClient({
  token,
  onWarning: (m) => console.log(`  warning: ${m}`),
});
const zoneSettings = await client.fetchZoneSettings(zoneTag);
let pages = 0;
let kept = 0;
let dropped = 0;
const sources = new Map<string, number>();
for await (const page of client.fetchFirewallEvents({
  zoneTag,
  since: new Date(0), // clamped to notOlderThan
  hostnames: ['test.wafgap.com', 'demo.wafgap.com'],
  settings: zoneSettings,
})) {
  pages++;
  kept += page.events.length;
  dropped += page.dropped;
  for (const e of page.events) sources.set(e.source, (sources.get(e.source) ?? 0) + 1);
}
// Counts only: no event data.
console.log(`  pages: ${pages}, events: ${kept}, dropped off-host: ${dropped}`);
for (const [src, n] of sources) console.log(`  source ${src}: ${n}`);

