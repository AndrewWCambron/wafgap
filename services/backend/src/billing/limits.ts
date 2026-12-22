/** The daily LLM analysis limits (THREAT_MODEL T2, DECISIONS #66). Pure and deterministic (rule 4). */
import { MAX_PROJECTS, type Plan } from './entitlement.js';

export interface AnalysisLimits {
  /** Per project per UTC day on the Free plan. */
  perProjectPerDay: number;
  /** Per project per UTC day on the Pro plan (DECISIONS #58). */
  perProjectPerDayPro: number;
  /** Everyone together. Bounds the LLM bill, whatever anyone pays. */
  globalPerDay: number;
  /** All Free users together; the rest of globalPerDay is kept for Pro. */
  freePerDay: number;
}

/** The per-project daily cap for the owner's plan: from the DB, never the LLM. */
export const perProjectCap = (limits: AnalysisLimits, plan: Plan): number => (plan === 'pro' ? limits.perProjectPerDayPro : limits.perProjectPerDay);

export interface UsageSubject {
  userId: string;
  zoneId: string;
  plan: Plan;
}

export interface UsageCounter {
  scope: 'user' | 'free_zone' | 'free' | 'total';
  key: string;
  limit: number;
}

/**
 * The counters one analysis is charged to. Always in this order, so concurrent reservations lock
 * rows in the same order (no deadlocks), with the row everyone shares last (held the shortest).
 * The Free zone limit stops several Free accounts from sharing one site; Pro is never charged to it.
 */
export function usageCounters(s: UsageSubject, limits: AnalysisLimits): UsageCounter[] {
  const user: UsageCounter = { scope: 'user', key: s.userId, limit: perProjectCap(limits, s.plan) * MAX_PROJECTS[s.plan] };
  const total: UsageCounter = { scope: 'total', key: '', limit: limits.globalPerDay };
  if (s.plan === 'pro') return [user, total];
  return [user, { scope: 'free_zone', key: s.zoneId, limit: limits.perProjectPerDay }, { scope: 'free', key: '', limit: limits.freePerDay }, total];
}
