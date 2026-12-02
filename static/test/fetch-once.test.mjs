// SPDX-FileCopyrightText: Copyright the personal-site contributors
// SPDX-License-Identifier: MIT

import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { fetchJsonOnce } from '../src/scripts/fetch-once.js';

const realFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = realFetch;
});

test('fetchJsonOnce: makes one request per URL and returns the same promise', async () => {
  let calls = 0;
  const payload = { ok: true };
  globalThis.fetch = async () => {
    calls += 1;
    return new Response(JSON.stringify(payload), {
      status: 200,
      headers: { 'content-type': 'application/json; charset=utf-8' },
    });
  };

  const url = 'https://example.test/one-request-per-url';
  const p1 = fetchJsonOnce(url);
  const p2 = fetchJsonOnce(url);
  assert.equal(p1, p2);

  const [r1, r2] = await Promise.all([p1, p2]);
  assert.deepEqual(r1, payload);
  assert.deepEqual(r2, payload);
  assert.equal(calls, 1);
});

test('fetchJsonOnce: does not cache failed requests (network, non-2xx, or non-JSON)', async () => {
  let attempt = 0;
  globalThis.fetch = async () => {
    attempt += 1;
    if (attempt === 1) throw new Error('network down');
    if (attempt === 2) {
      return new Response(JSON.stringify({ error: 'nope' }), {
        status: 503,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (attempt === 3) {
      return new Response('<html>oops</html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });
    }
    return new Response(JSON.stringify({ recovered: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  const url = 'https://example.test/failures-not-cached';
  await assert.rejects(() => fetchJsonOnce(url), /network down/);
  await assert.rejects(() => fetchJsonOnce(url), /HTTP 503/);
  await assert.rejects(() => fetchJsonOnce(url), /HTTP 200/);

  const res = await fetchJsonOnce(url);
  assert.deepEqual(res, { recovered: true });
  assert.equal(attempt, 4);
});

test('fetchJsonOnce: rejects 200 responses whose content-type is not application/json', async () => {
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    return new Response('plain text', {
      status: 200,
      headers: { 'content-type': 'text/plain' },
    });
  };

  const url = 'https://example.test/non-json-200';
  await assert.rejects(() => fetchJsonOnce(url), /HTTP 200/);
  assert.equal(calls, 1);
});
