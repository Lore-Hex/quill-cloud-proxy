import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_RETRY_DELAY_MS,
  MAX_TOTAL_DELAY_MS,
  MIN_RETRY_DELAY_MS,
  RETRY_MARGIN_MS,
  createModelFetcher,
  parseRetryAfter,
} from './download.mjs';

const NOW = Date.UTC(2026, 11, 20, 12, 0, 0); // Sun, 20 Dec 2026 12:00:00 GMT
const TEST_URL = 'https://model.invalid/config.json?sample=omitted';

function makeResponse(status, { headers, bodyText = 'sensitive-body-text', onCancel, cancelError, arrayBufferError } = {}) {
  let cancelled = false;
  const responseHeaders = headers === undefined
    ? new Headers()
    : headers instanceof Headers || typeof headers.get === 'function'
      ? headers
      : new Headers(headers);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: responseHeaders,
    body: {
      async cancel() {
        cancelled = true;
        onCancel?.();
        if (cancelError) throw cancelError;
      },
    },
    async arrayBuffer() {
      if (arrayBufferError) throw arrayBufferError;
      return new TextEncoder().encode(bodyText).buffer;
    },
    get cancelled() {
      return cancelled;
    },
  };
}

function assertSafeError(err, file, status) {
  assert.ok(err instanceof Error);
  assert.equal(err.message, `Model download failed: ${file} ${status}`);
  assert.ok(!err.message.includes('https://'));
  assert.ok(!err.message.includes('sample=omitted'));
  assert.ok(!err.message.includes('sensitive-body-text'));
  return true;
}

test('returns ok response without sleeping or cancelling body', async () => {
  const sleeps = [];
  const okResponse = makeResponse(200, { bodyText: 'model-bytes' });
  const fetchModelFile = createModelFetcher({
    fetch: async () => okResponse,
    sleep: async (ms) => { sleeps.push(ms); },
    clock: () => NOW,
  });

  const response = await fetchModelFile(TEST_URL, 'config.json');
  assert.equal(response, okResponse);
  assert.equal(okResponse.cancelled, false);
  assert.deepEqual(sleeps, []);
  const text = new TextDecoder().decode(await response.arrayBuffer());
  assert.equal(text, 'model-bytes');
});

test('retries once on 429 with integer Retry-After, cancelling body before waiting', async () => {
  const events = [];
  const urls = [];
  const first = makeResponse(429, {
    headers: { 'Retry-After': '10' },
    onCancel: () => events.push('cancel:1'),
  });
  const second = makeResponse(200, {
    bodyText: 'ok-data',
    onCancel: () => events.push('cancel:2'),
  });
  const responses = [first, second];

  const fetchModelFile = createModelFetcher({
    fetch: async (url) => {
      urls.push(url);
      events.push(`fetch:${urls.length}`);
      return responses.shift();
    },
    sleep: async (ms) => {
      events.push(`sleep:${ms}`);
    },
    clock: () => NOW,
  });

  const response = await fetchModelFile(TEST_URL, 'config.json');
  assert.equal(response, second);
  assert.equal(first.cancelled, true);
  assert.equal(second.cancelled, false);
  assert.deepEqual(urls, [TEST_URL, TEST_URL]);
  assert.deepEqual(events, ['fetch:1', 'cancel:1', `sleep:${10_000 + RETRY_MARGIN_MS}`, 'fetch:2']);
});

test('enforces minimum 1 second wait on Retry-After: 0 and trims HTTP OWS', async () => {
  const sleeps = [];
  const responses = [
    makeResponse(429, { headers: { 'Retry-After': '0' } }),
    makeResponse(200),
    makeResponse(429, { headers: { get: (name) => (name.toLowerCase() === 'retry-after' ? ' \t15\t ' : null) } }),
    makeResponse(200),
  ];

  const fetchModelFile = createModelFetcher({
    fetch: async () => responses.shift(),
    sleep: async (ms) => { sleeps.push(ms); },
    clock: () => NOW,
  });

  await fetchModelFile(TEST_URL, 'config.json');
  await fetchModelFile(TEST_URL, 'vocab.txt');
  assert.deepEqual(sleeps, [MIN_RETRY_DELAY_MS, 15_000 + RETRY_MARGIN_MS]);
});

test('respects strict valid HTTP-date Retry-After for future, present, past, and leap day', async () => {
  const sleeps = [];
  let now = NOW;
  const responses = [
    makeResponse(429, { headers: { 'Retry-After': 'Sun, 20 Dec 2026 12:00:30 GMT' } }),
    makeResponse(200),
    makeResponse(429, { headers: { 'Retry-After': 'Sun, 20 Dec 2026 12:00:00 GMT' } }),
    makeResponse(200),
    makeResponse(429, { headers: { 'Retry-After': 'Sun, 20 Dec 2026 11:59:50 GMT' } }),
    makeResponse(200),
    makeResponse(429, { headers: { 'Retry-After': 'Thu, 29 Feb 2024 00:00:10 GMT' } }),
    makeResponse(200),
  ];

  const fetchModelFile = createModelFetcher({
    fetch: async () => responses.shift(),
    sleep: async (ms) => { sleeps.push(ms); },
    clock: () => now,
  });

  await fetchModelFile(TEST_URL, 'config.json');
  await fetchModelFile(TEST_URL, 'tokenizer.json');
  await fetchModelFile(TEST_URL, 'vocab.txt');
  now = Date.UTC(2024, 1, 29, 0, 0, 0); // Thu, 29 Feb 2024 00:00:00 GMT
  await fetchModelFile(TEST_URL, 'LICENSE');

  assert.deepEqual(sleeps, [
    30_000 + RETRY_MARGIN_MS,
    MIN_RETRY_DELAY_MS,
    MIN_RETRY_DELAY_MS,
    10_000 + RETRY_MARGIN_MS,
  ]);
});

test('waits 310 seconds when 429 has no Retry-After header', async () => {
  const sleeps = [];
  const first = makeResponse(429);
  const second = makeResponse(200);
  const responses = [first, second];

  const fetchModelFile = createModelFetcher({
    fetch: async () => responses.shift(),
    sleep: async (ms) => { sleeps.push(ms); },
    clock: () => NOW,
  });

  const response = await fetchModelFile(TEST_URL, 'config.json');
  assert.equal(response, second);
  assert.equal(first.cancelled, true);
  assert.deepEqual(sleeps, [DEFAULT_RETRY_DELAY_MS]);
  assert.equal(DEFAULT_RETRY_DELAY_MS, 310_000);
});

test('permits at most one retry per file and throws safe error if retry still fails', async () => {
  const sleeps = [];
  const first = makeResponse(429, { headers: { 'Retry-After': '5' } });
  const second = makeResponse(429, { headers: { 'Retry-After': '5' } });
  const responses = [first, second];
  let calls = 0;

  const fetchModelFile = createModelFetcher({
    fetch: async () => {
      calls += 1;
      return responses.shift();
    },
    sleep: async (ms) => { sleeps.push(ms); },
    clock: () => NOW,
  });

  await assert.rejects(
    () => fetchModelFile(TEST_URL, 'config.json'),
    (err) => assertSafeError(err, 'config.json', 429),
  );
  assert.equal(calls, 2);
  assert.deepEqual(sleeps, [5_000 + RETRY_MARGIN_MS]);
  assert.equal(first.cancelled, true);
  assert.equal(second.cancelled, true);
});

test('throws safe error with final status when 429 retry returns another non-ok status', async () => {
  const sleeps = [];
  const responses = [
    makeResponse(429, { headers: { 'Retry-After': '2' } }),
    makeResponse(503, { headers: { 'Retry-After': '2' } }),
  ];
  let calls = 0;

  const fetchModelFile = createModelFetcher({
    fetch: async () => {
      calls += 1;
      return responses.shift();
    },
    sleep: async (ms) => { sleeps.push(ms); },
    clock: () => NOW,
  });

  await assert.rejects(
    () => fetchModelFile(TEST_URL, 'vocab.txt'),
    (err) => assertSafeError(err, 'vocab.txt', 503),
  );
  assert.equal(calls, 2);
  assert.deepEqual(sleeps, [2_000 + RETRY_MARGIN_MS]);
});

test('enforces shared 12-minute cumulative budget across files without truncating waits', async () => {
  assert.equal(MAX_TOTAL_DELAY_MS, 720_000);
  const sleeps = [];
  const overBudgetResponse = makeResponse(429, { headers: { 'Retry-After': '100' } });
  const responses = [
    makeResponse(429), // 310s
    makeResponse(200),
    makeResponse(429), // 310s -> 620s total
    makeResponse(200),
    overBudgetResponse, // 101s -> 721s > 720s, must reject without sleep/truncation
    makeResponse(200),
  ];
  let calls = 0;

  const fetchModelFile = createModelFetcher({
    fetch: async () => {
      calls += 1;
      return responses.shift();
    },
    sleep: async (ms) => { sleeps.push(ms); },
    clock: () => NOW,
  });

  await fetchModelFile(TEST_URL, 'config.json');
  await fetchModelFile(TEST_URL, 'tokenizer.json');
  await assert.rejects(
    () => fetchModelFile(TEST_URL, 'tokenizer_config.json'),
    (err) => assertSafeError(err, 'tokenizer_config.json', 429),
  );

  assert.equal(calls, 5);
  assert.equal(overBudgetResponse.cancelled, true);
  assert.deepEqual(sleeps, [310_000, 310_000]);
});

test('allows exact 12-minute cumulative budget and rejects any additional wait', async () => {
  const sleeps = [];
  const exhaustedResponse = makeResponse(429, { headers: { 'Retry-After': '0' } });
  const responses = [
    makeResponse(429), // 310s
    makeResponse(200),
    makeResponse(429), // 310s -> 620s
    makeResponse(200),
    makeResponse(429, { headers: { 'Retry-After': '99' } }), // 100s -> 720s exact
    makeResponse(200),
    exhaustedResponse, // 1s -> 721s > 720s
  ];

  const fetchModelFile = createModelFetcher({
    fetch: async () => responses.shift(),
    sleep: async (ms) => { sleeps.push(ms); },
    clock: () => NOW,
  });

  await fetchModelFile(TEST_URL, 'config.json');
  await fetchModelFile(TEST_URL, 'tokenizer.json');
  await fetchModelFile(TEST_URL, 'tokenizer_config.json');
  await assert.rejects(
    () => fetchModelFile(TEST_URL, 'vocab.txt'),
    (err) => assertSafeError(err, 'vocab.txt', 429),
  );

  assert.equal(exhaustedResponse.cancelled, true);
  assert.deepEqual(sleeps, [310_000, 310_000, 100_000]);
});

test('rejects single over-budget integer or HTTP-date Retry-After without retry or truncation', async () => {
  const overBudgetHeaders = [
    '720', // 720s + 1s margin = 721s > 720s
    '3600',
    'Sun, 20 Dec 2026 12:12:00 GMT', // 720s + 1s margin > 720s
    'Sun, 20 Dec 2026 12:20:00 GMT',
  ];

  for (const headerValue of overBudgetHeaders) {
    const sleeps = [];
    const first = makeResponse(429, { headers: { 'Retry-After': headerValue } });
    let calls = 0;

    const fetchModelFile = createModelFetcher({
      fetch: async () => {
        calls += 1;
        return first;
      },
      sleep: async (ms) => { sleeps.push(ms); },
      clock: () => NOW,
    });

    await assert.rejects(
      () => fetchModelFile(TEST_URL, 'onnx/model_q4.onnx'),
      (err) => assertSafeError(err, 'onnx/model_q4.onnx', 429),
    );
    assert.equal(calls, 1, `expected no retry for ${headerValue}`);
    assert.deepEqual(sleeps, [], `expected no sleep for ${headerValue}`);
    assert.equal(first.cancelled, true);
  }
});

test('rejects malformed, combined, and unsafe Retry-After values without retry', async () => {
  const combinedInts = new Headers();
  combinedInts.append('Retry-After', '5');
  combinedInts.append('Retry-After', '10');

  const duplicateInts = new Headers();
  duplicateInts.append('Retry-After', '5');
  duplicateInts.append('Retry-After', '5');

  const combinedMixed = new Headers();
  combinedMixed.append('Retry-After', '5');
  combinedMixed.append('Retry-After', 'Sun, 20 Dec 2026 12:00:10 GMT');

  const combinedDates = new Headers();
  combinedDates.append('Retry-After', 'Sun, 20 Dec 2026 12:00:10 GMT');
  combinedDates.append('Retry-After', 'Sun, 20 Dec 2026 12:00:20 GMT');

  const badHeaderCases = [
    { label: 'empty string', headers: { 'Retry-After': '' } },
    { label: 'whitespace only', headers: { 'Retry-After': '   ' } },
    { label: 'negative integer', headers: { 'Retry-After': '-5' } },
    { label: 'negative zero', headers: { 'Retry-After': '-0' } },
    { label: 'explicit plus', headers: { 'Retry-After': '+5' } },
    { label: 'decimal', headers: { 'Retry-After': '1.5' } },
    { label: 'scientific notation', headers: { 'Retry-After': '1e2' } },
    { label: 'units suffix', headers: { 'Retry-After': '5s' } },
    { label: 'internal space', headers: { 'Retry-After': '1 0' } },
    { label: 'trailing comma', headers: { 'Retry-After': '5,' } },
    { label: 'combined ints', headers: combinedInts },
    { label: 'duplicate ints', headers: duplicateInts },
    { label: 'combined int and date', headers: combinedMixed },
    { label: 'combined dates', headers: combinedDates },
    { label: 'unsafe integer', headers: { 'Retry-After': '9007199254740992' } },
    { label: 'huge integer', headers: { 'Retry-After': '999999999999999999999999999' } },
    { label: 'excessive length', headers: { 'Retry-After': `${'0'.repeat(200)}5` } },
    { label: 'ISO 8601 date', headers: { 'Retry-After': '2026-12-20T12:00:10Z' } },
    { label: 'UTC instead of GMT', headers: { 'Retry-After': 'Sun, 20 Dec 2026 12:00:10 UTC' } },
    { label: 'wrong weekday', headers: { 'Retry-After': 'Mon, 20 Dec 2026 12:00:10 GMT' } },
    { label: 'non-leap Feb 29', headers: { 'Retry-After': 'Sun, 29 Feb 2026 12:00:00 GMT' } },
    { label: 'April 31', headers: { 'Retry-After': 'Thu, 31 Apr 2026 12:00:00 GMT' } },
    { label: 'hour 24', headers: { 'Retry-After': 'Sun, 20 Dec 2026 24:00:00 GMT' } },
    { label: 'second 60', headers: { 'Retry-After': 'Sun, 20 Dec 2026 23:59:60 GMT' } },
    { label: 'single-digit day', headers: { 'Retry-After': 'Sun, 6 Nov 1994 08:49:37 GMT' } },
    { label: 'wrong case', headers: { 'Retry-After': 'sun, 20 Dec 2026 12:00:10 GMT' } },
    { label: 'RFC 850 obs-date', headers: { 'Retry-After': 'Sunday, 20-Dec-26 12:00:10 GMT' } },
    { label: 'asctime obs-date', headers: { 'Retry-After': 'Sun Dec 20 12:00:10 2026' } },
    { label: 'year 0000', headers: { 'Retry-After': 'Thu, 01 Jan 0000 00:00:00 GMT' } },
    { label: 'CRLF control chars', headers: { get: () => '5\r\n' } },
    { label: 'non-ASCII whitespace', headers: { get: () => '\u00a05' } },
    { label: 'non-string header', headers: { get: () => ['5'] } },
  ];

  for (const { label, headers } of badHeaderCases) {
    const sleeps = [];
    const first = makeResponse(429, { headers });
    let calls = 0;

    const fetchModelFile = createModelFetcher({
      fetch: async () => {
        calls += 1;
        return first;
      },
      sleep: async (ms) => { sleeps.push(ms); },
      clock: () => NOW,
    });

    await assert.rejects(
      () => fetchModelFile(TEST_URL, 'config.json'),
      (err) => assertSafeError(err, 'config.json', 429),
    );
    assert.equal(calls, 1, `expected no retry for ${label}`);
    assert.deepEqual(sleeps, [], `expected no sleep for ${label}`);
    assert.equal(first.cancelled, true, `expected body cancel for ${label}`);
  }

  assert.equal(parseRetryAfter('Sun, 20 Dec 2026 12:00:10 GMT', Number.NaN), null);
});

test('does not retry non-429 HTTP statuses even if Retry-After is present', async () => {
  for (const status of [403, 404, 500, 502, 503]) {
    const sleeps = [];
    const first = makeResponse(status, { headers: { 'Retry-After': '1' } });
    let calls = 0;

    const fetchModelFile = createModelFetcher({
      fetch: async () => {
        calls += 1;
        return first;
      },
      sleep: async (ms) => { sleeps.push(ms); },
      clock: () => NOW,
    });

    await assert.rejects(
      () => fetchModelFile(TEST_URL, 'config.json'),
      (err) => assertSafeError(err, 'config.json', status),
    );
    assert.equal(calls, 1);
    assert.deepEqual(sleeps, []);
    assert.equal(first.cancelled, true);
  }
});

test('does not retry network errors or response body read errors', async () => {
  const networkErr = new TypeError('socket hang up');
  let initialCalls = 0;
  const sleeps1 = [];
  const fetcher1 = createModelFetcher({
    fetch: async () => {
      initialCalls += 1;
      throw networkErr;
    },
    sleep: async (ms) => { sleeps1.push(ms); },
    clock: () => NOW,
  });

  await assert.rejects(() => fetcher1(TEST_URL, 'config.json'), (err) => err === networkErr);
  assert.equal(initialCalls, 1);
  assert.deepEqual(sleeps1, []);

  let retryCalls = 0;
  const sleeps2 = [];
  const fetcher2 = createModelFetcher({
    fetch: async () => {
      retryCalls += 1;
      if (retryCalls === 1) return makeResponse(429, { headers: { 'Retry-After': '1' } });
      throw networkErr;
    },
    sleep: async (ms) => { sleeps2.push(ms); },
    clock: () => NOW,
  });

  await assert.rejects(() => fetcher2(TEST_URL, 'config.json'), (err) => err === networkErr);
  assert.equal(retryCalls, 2);
  assert.deepEqual(sleeps2, [1_000 + RETRY_MARGIN_MS]);

  const bodyErr = new Error('stream aborted');
  let bodyCalls = 0;
  const fetcher3 = createModelFetcher({
    fetch: async () => {
      bodyCalls += 1;
      return makeResponse(200, { arrayBufferError: bodyErr });
    },
    sleep: async () => { throw new Error('unexpected sleep'); },
    clock: () => NOW,
  });

  const okResponse = await fetcher3(TEST_URL, 'config.json');
  await assert.rejects(() => okResponse.arrayBuffer(), (err) => err === bodyErr);
  assert.equal(bodyCalls, 1);
});

test('cancels real ReadableStream body on native Response before waiting and handles cancel errors', async () => {
  const events = [];
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('rate limited'));
    },
    cancel() {
      events.push('stream-cancel');
    },
  });
  const responses = [
    new Response(stream, { status: 429, headers: { 'Retry-After': '3' } }),
    new Response('real-model-bytes', { status: 200 }),
  ];

  const fetchModelFile = createModelFetcher({
    fetch: async () => {
      events.push('fetch');
      return responses.shift();
    },
    sleep: async (ms) => {
      events.push(`sleep:${ms}`);
    },
    clock: () => NOW,
  });

  const response = await fetchModelFile(TEST_URL, 'MODEL_CARD.md');
  assert.equal(await response.text(), 'real-model-bytes');
  assert.deepEqual(events, ['fetch', 'stream-cancel', `sleep:${3_000 + RETRY_MARGIN_MS}`, 'fetch']);

  const cancelErrSleeps = [];
  const cancelErrResponses = [
    makeResponse(429, { headers: { 'Retry-After': '2' }, cancelError: new Error('cancel failed') }),
    makeResponse(200),
  ];
  const resilientFetcher = createModelFetcher({
    fetch: async () => cancelErrResponses.shift(),
    sleep: async (ms) => { cancelErrSleeps.push(ms); },
    clock: () => NOW,
  });

  const ok = await resilientFetcher(TEST_URL, 'LICENSE');
  assert.equal(ok.status, 200);
  assert.deepEqual(cancelErrSleeps, [2_000 + RETRY_MARGIN_MS]);
});

test('keeps cumulative delay budget isolated per fetcher instance', async () => {
  const makeExhaustedFetcher = () => {
    const responses = [
      makeResponse(429, { headers: { 'Retry-After': '719' } }), // 720s exact
      makeResponse(200),
    ];
    const sleeps = [];
    const fetchModelFile = createModelFetcher({
      fetch: async () => responses.shift(),
      sleep: async (ms) => { sleeps.push(ms); },
      clock: () => NOW,
    });
    return { fetchModelFile, sleeps };
  };

  const firstBuild = makeExhaustedFetcher();
  const secondBuild = makeExhaustedFetcher();

  await firstBuild.fetchModelFile(TEST_URL, 'config.json');
  await secondBuild.fetchModelFile(TEST_URL, 'config.json');

  assert.deepEqual(firstBuild.sleeps, [MAX_TOTAL_DELAY_MS]);
  assert.deepEqual(secondBuild.sleeps, [MAX_TOTAL_DELAY_MS]);
});
