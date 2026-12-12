import { test } from 'node:test';
import assert from 'node:assert/strict';
import { backoffMs, fetchWithRetry, parseRetryAfter } from '../src/index.js';

function fakeFetch(sequence: (number | Error | { status: number; retryAfter: string })[]) {
  let calls = 0;
  const fn = async () => {
    const step = sequence[Math.min(calls, sequence.length - 1)]!;
    calls++;
    if (step instanceof Error) throw step;
    if (typeof step === 'number') return new Response('x', { status: step });
    return new Response('x', { status: step.status, headers: { 'retry-after': step.retryAfter } });
  };
  return { fn, calls: () => calls };
}

function recorder() {
  const sleeps: number[] = [];
  return { sleeps, sleep: async (ms: number) => void sleeps.push(ms) };
}

const opts = (sleep: (ms: number) => Promise<void>) => ({ sleep, random: () => 0.5, now: () => 0 });

test('retries 5xx and succeeds on the 5th attempt', async () => {
  const f = fakeFetch([503, 503, 503, 503, 200]);
  const r = recorder();
  const res = await fetchWithRetry(f.fn, opts(r.sleep));
  assert.equal(res.status, 200);
  assert.equal(f.calls(), 5);
  // random=0.5 → half of min(cap, 500 * 2^n)
  assert.deepEqual(r.sleeps, [250, 500, 1000, 2000]);
});

test('gives up after exactly 5 attempts and returns the last response', async () => {
  const f = fakeFetch([503]);
  const r = recorder();
  const res = await fetchWithRetry(f.fn, opts(r.sleep));
  assert.equal(res.status, 503);
  assert.equal(f.calls(), 5);
  assert.equal(r.sleeps.length, 4);
});

test('backoff is full jitter, bounded by the exponential ceiling and the cap', () => {
  const base = { baseMs: 500, capMs: 20_000 };
  assert.equal(backoffMs(0, { ...base, random: () => 0 }), 0);
  assert.equal(backoffMs(3, { ...base, random: () => 0.999999 }), 3999);
  assert.equal(backoffMs(10, { ...base, random: () => 0.999999 }), 19_999); // capped
});

test('respects Retry-After seconds on 429', async () => {
  const f = fakeFetch([{ status: 429, retryAfter: '3' }, 200]);
  const r = recorder();
  const res = await fetchWithRetry(f.fn, opts(r.sleep));
  assert.equal(res.status, 200);
  assert.deepEqual(r.sleeps, [3000]);
});

test('respects Retry-After HTTP dates', () => {
  const now = Date.parse('2026-12-12T10:00:00Z');
  assert.equal(parseRetryAfter('Sat, 12 Dec 2026 10:00:07 GMT', now), 7000);
  assert.equal(parseRetryAfter('garbage', now), null);
  assert.equal(parseRetryAfter(null, now), null);
});

test('stops retrying when Retry-After exceeds the maximum', async () => {
  const f = fakeFetch([{ status: 429, retryAfter: '3600' }, 200]);
  const r = recorder();
  const res = await fetchWithRetry(f.fn, opts(r.sleep));
  assert.equal(res.status, 429);
  assert.equal(f.calls(), 1);
});

test('does not retry 4xx other than 429', async () => {
  for (const status of [400, 401, 403, 404]) {
    const f = fakeFetch([status, 200]);
    const res = await fetchWithRetry(f.fn, opts(recorder().sleep));
    assert.equal(res.status, status);
    assert.equal(f.calls(), 1);
  }
});

test('retries network errors and rethrows the last one', async () => {
  const ok = fakeFetch([new Error('ECONNRESET'), 200]);
  assert.equal((await fetchWithRetry(ok.fn, opts(recorder().sleep))).status, 200);

  const bad = fakeFetch([new Error('ECONNRESET')]);
  await assert.rejects(fetchWithRetry(bad.fn, opts(recorder().sleep)), /ECONNRESET/);
  assert.equal(bad.calls(), 5);
});
