// Build/test time only. Retry helper for model file downloads on HTTP 429.
import { setTimeout as delay } from 'node:timers/promises';

export const MAX_TOTAL_DELAY_MS = 12 * 60 * 1000;
export const DEFAULT_RETRY_DELAY_MS = 310 * 1000;
export const MIN_RETRY_DELAY_MS = 1000;
export const RETRY_MARGIN_MS = 1000;

const MAX_HEADER_LENGTH = 128;
const MAX_SAFE_SECONDS = Math.floor((Number.MAX_SAFE_INTEGER - RETRY_MARGIN_MS) / 1000);
const INTEGER_SECONDS_RE = /^[0-9]+$/;

function parseHttpDate(value) {
  // Reject dates normalized by the parser (including a wrong weekday), obsolete
  // formats, and combined headers. IMF-fixdate is always exactly 29 bytes.
  if (value.length !== 29) return null;
  const date = new Date(value);
  return date.getUTCFullYear() >= 100 && date.toUTCString() === value ? date.getTime() : null;
}

export function parseRetryAfter(rawHeader, nowMs) {
  if (rawHeader === null || rawHeader === undefined) return DEFAULT_RETRY_DELAY_MS;
  if (typeof rawHeader !== 'string' || rawHeader.length > MAX_HEADER_LENGTH) return null;
  const value = rawHeader.replace(/^[ \t]+|[ \t]+$/g, '');
  if (value.length === 0) return null;

  if (INTEGER_SECONDS_RE.test(value)) {
    const seconds = Number(value);
    if (!Number.isSafeInteger(seconds) || seconds > MAX_SAFE_SECONDS) return null;
    return Math.max(MIN_RETRY_DELAY_MS, seconds * 1000 + RETRY_MARGIN_MS);
  }

  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) return null;
  const targetMs = parseHttpDate(value);
  if (targetMs === null) return null;
  const deltaMs = targetMs - nowMs;
  if (!Number.isFinite(deltaMs) || deltaMs > Number.MAX_SAFE_INTEGER - RETRY_MARGIN_MS) return null;
  return Math.max(MIN_RETRY_DELAY_MS, Math.ceil(deltaMs) + RETRY_MARGIN_MS);
}

async function cancelBody(response) {
  try {
    await response?.body?.cancel?.();
  } catch {}
}

export class ModelStatusError extends Error {}

function downloadError(file, status) {
  return new ModelStatusError(`Model download failed: ${file} ${status}`);
}

export function createModelFetcher({ fetch = globalThis.fetch, sleep = delay, clock = Date.now } = {}) {
  let totalDelayMs = 0;

  return async function fetchModelFile(url, file) {
    let response = await fetch(url);
    if (response.ok) return response;

    if (response.status !== 429) {
      await cancelBody(response);
      throw downloadError(file, response.status);
    }

    const rawRetryAfter = response.headers.get('retry-after');
    await cancelBody(response);
    const delayMs = parseRetryAfter(rawRetryAfter, clock());

    if (delayMs === null || delayMs > MAX_TOTAL_DELAY_MS - totalDelayMs) {
      throw downloadError(file, response.status);
    }

    totalDelayMs += delayMs;
    await sleep(delayMs);

    response = await fetch(url);
    if (response.ok) return response;

    await cancelBody(response);
    throw downloadError(file, response.status);
  };
}
