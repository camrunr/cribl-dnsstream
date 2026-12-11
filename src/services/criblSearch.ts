import type { TimeScopeValue } from '../types/dns';

const SEARCH_GROUP = 'default_search';
const MAX_CONCURRENT_JOBS = 3;
const POLL_INTERVAL_MS = 500;
const MAX_POLL_ATTEMPTS = 180;

function getApiBase(): string {
  return window.CRIBL_API_URL ?? '/api/v1';
}

// Simple semaphore to avoid triggering Cribl Search 429 concurrency limits
let activeJobs = 0;
const waitQueue: Array<() => void> = [];

function acquireSlot(signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(new DOMException('Search aborted', 'AbortError'));
  }
  if (activeJobs < MAX_CONCURRENT_JOBS) {
    activeJobs += 1;
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      const idx = waitQueue.indexOf(grant);
      if (idx >= 0) waitQueue.splice(idx, 1);
      reject(new DOMException('Search aborted', 'AbortError'));
    };
    const grant = () => {
      signal?.removeEventListener('abort', onAbort);
      activeJobs += 1;
      resolve();
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    waitQueue.push(grant);
  });
}

function releaseSlot() {
  activeJobs = Math.max(0, activeJobs - 1);
  const next = waitQueue.shift();
  if (next) next();
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException('Search aborted', 'AbortError'));
      return;
    }
    const timer = window.setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      window.clearTimeout(timer);
      reject(new DOMException('Search aborted', 'AbortError'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function cancelSearchJob(jobId: string): Promise<void> {
  try {
    await fetch(`${getApiBase()}/m/${SEARCH_GROUP}/search/jobs/${encodeURIComponent(jobId)}/cancel`, {
      method: 'POST',
    });
  } catch {
    // Best-effort cancellation
  }
}

export interface SearchRunOptions {
  timeScope: TimeScopeValue;
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

export interface SearchResultPayload<T> {
  rows: T[];
  jobId: string;
  totalEventCount?: number;
}

function parseNdjsonResults<T>(text: string): { rows: T[]; totalEventCount?: number } {
  const lines = text.split('\n').filter((line) => line.trim().length > 0);
  const rows: T[] = [];
  let totalEventCount: number | undefined;

  for (let i = 0; i < lines.length; i += 1) {
    try {
      const parsed = JSON.parse(lines[i]) as Record<string, unknown>;
      // First line in Cribl Search NDJSON is the metadata envelope containing isFinished / job
      if (i === 0 && ('isFinished' in parsed || 'job' in parsed)) {
        if (typeof parsed.totalEventCount === 'number') {
          totalEventCount = parsed.totalEventCount;
        }
        continue;
      }
      rows.push(parsed as T);
    } catch {
      // Skip malformed line if any
    }
  }
  return { rows, totalEventCount };
}

/**
 * Executes a KQL query against Cribl Search (/m/default_search/search/jobs),
 * polls until completed, and returns parsed result rows.
 */
export async function runCriblSearch<T = Record<string, unknown>>(
  query: string,
  options: SearchRunOptions,
): Promise<SearchResultPayload<T>> {
  const { timeScope, limit = 500, offset = 0, signal } = options;

  await acquireSlot(signal);
  let jobId: string | null = null;

  try {
    const timezone =
      timeScope.timezoneMode === 'utc'
        ? 'UTC'
        : Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';

    const body: Record<string, unknown> = {
      query,
      earliest: timeScope.earliest,
      latest: timeScope.latest,
      timezone,
    };

    // Create search job with 429 retry handling
    let createRes: Response | null = null;
    for (let attempt = 0; attempt < 3; attempt += 1) {
      createRes = await fetch(`${getApiBase()}/m/${SEARCH_GROUP}/search/jobs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(body),
        signal,
      });
      if (createRes.status === 429 && attempt < 2) {
        const retryAfter = Number(createRes.headers.get('retry-after') ?? '2');
        await sleep(Math.min(Math.max(retryAfter, 1), 10) * 1000, signal);
        continue;
      }
      break;
    }

    if (!createRes || !createRes.ok) {
      const errText = createRes ? await createRes.text().catch(() => '') : 'Network failure';
      throw new Error(`Search job creation failed (${createRes?.status ?? 'ERR'}): ${errText.slice(0, 240)}`);
    }

    const createdJson = (await createRes.json()) as {
      items?: Array<{ id?: string; status?: string }>;
      id?: string;
      status?: string;
    };
    const jobObj = createdJson.items?.[0] ?? createdJson;
    jobId = jobObj?.id ?? null;
    if (!jobId) {
      throw new Error('Cribl Search did not return a job ID');
    }

    let status = (jobObj.status ?? 'queued').toLowerCase();

    // Poll job status until terminal state
    for (let poll = 0; poll < MAX_POLL_ATTEMPTS; poll += 1) {
      if (status === 'completed') break;
      if (status === 'failed' || status === 'canceled' || status === 'cancelled') {
        throw new Error(`Search job ${jobId} ended with status: ${status}`);
      }
      await sleep(POLL_INTERVAL_MS, signal);

      const statusRes = await fetch(
        `${getApiBase()}/m/${SEARCH_GROUP}/search/jobs/${encodeURIComponent(jobId)}/status`,
        {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal,
        },
      );
      if (!statusRes.ok) {
        const txt = await statusRes.text().catch(() => '');
        throw new Error(`Failed to check search job status (${statusRes.status}): ${txt.slice(0, 200)}`);
      }
      const statusJson = (await statusRes.json()) as {
        items?: Array<{ status?: string; error?: string }>;
        status?: string;
        error?: string;
      };
      const statusObj = statusJson.items?.[0] ?? statusJson;
      status = (statusObj?.status ?? '').toLowerCase();
      if (status === 'failed') {
        throw new Error(statusObj?.error || `Search job ${jobId} failed`);
      }
    }

    if (status !== 'completed') {
      void cancelSearchJob(jobId);
      throw new Error(`Search job ${jobId} timed out before completing`);
    }

    const resultsUrl = `${getApiBase()}/m/${SEARCH_GROUP}/search/jobs/${encodeURIComponent(jobId)}/results?limit=${limit}&offset=${offset}`;
    const resultsRes = await fetch(resultsUrl, {
      method: 'GET',
      headers: { Accept: 'application/x-ndjson, application/json, text/plain' },
      signal,
    });
    if (!resultsRes.ok) {
      const txt = await resultsRes.text().catch(() => '');
      throw new Error(`Failed to retrieve search results (${resultsRes.status}): ${txt.slice(0, 200)}`);
    }

    const rawText = await resultsRes.text();
    const { rows, totalEventCount } = parseNdjsonResults<T>(rawText);
    return { rows, jobId, totalEventCount };
  } catch (err) {
    if (signal?.aborted && jobId) {
      void cancelSearchJob(jobId);
    }
    throw err;
  } finally {
    releaseSlot();
  }
}

export interface CriblDatasetSummary {
  id: string;
  description?: string;
  type?: string;
  provider?: string;
}

export async function listCriblDatasets(signal?: AbortSignal): Promise<CriblDatasetSummary[]> {
  const res = await fetch(`${getApiBase()}/m/${SEARCH_GROUP}/search/datasets`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });
  if (!res.ok) {
    throw new Error(`Unable to list datasets (${res.status})`);
  }
  const json = (await res.json()) as { items?: CriblDatasetSummary[] };
  return json.items ?? [];
}
