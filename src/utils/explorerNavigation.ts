import type { ExplorerFilters } from '../services/dnsQueries';

const EXPLORER_PREFIX = '/explorer--';
const FILTER_KEYS: Array<keyof ExplorerFilters> = [
  'search',
  'hostname',
  'src',
  'dst',
  'rcode',
  'qtype',
  'proto',
  'activity',
];

function normalizeFilters(input: Partial<Record<keyof ExplorerFilters, unknown>> | null | undefined): ExplorerFilters {
  const out: ExplorerFilters = {};
  if (!input) return out;
  for (const key of FILTER_KEYS) {
    const raw = input[key];
    if (typeof raw === 'string') {
      const trimmed = raw.trim();
      if (trimmed) out[key] = trimmed;
    }
  }
  return out;
}

function toBase64Url(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(token: string): string | null {
  try {
    const padded = token.replace(/-/g, '+').replace(/_/g, '/');
    const mod = padded.length % 4;
    const b64 = mod === 0 ? padded : padded + '='.repeat(4 - mod);
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

export function isExplorerPath(pathname: string): boolean {
  return (
    pathname === '/explorer' ||
    pathname.startsWith(EXPLORER_PREFIX) ||
    pathname.startsWith('/explorer/')
  );
}

/**
 * Encodes Explorer filters into a single, dot-free, query-string-free path segment
 * (`/explorer--<base64url>`). This avoids query-param stripping in sandboxed iframe
 * host URL synchronization and keeps relative `./assets/*` paths valid on reload.
 */
export function buildExplorerPath(filters: ExplorerFilters): string {
  const clean = normalizeFilters(filters);
  if (Object.keys(clean).length === 0) {
    return '/explorer';
  }
  return `${EXPLORER_PREFIX}${toBase64Url(JSON.stringify(clean))}`;
}

export function parseExplorerFilters(
  pathname: string,
  searchParams: URLSearchParams,
  locationState?: unknown,
): ExplorerFilters {
  const merged: ExplorerFilters = {};

  // 1. Lowest priority: router state fallback (if host stripped URL completely)
  if (locationState && typeof locationState === 'object' && 'explorerFilters' in locationState) {
    Object.assign(
      merged,
      normalizeFilters((locationState as { explorerFilters?: ExplorerFilters }).explorerFilters),
    );
  }

  // 2. Legacy / direct query-param fallback (?hostname=..., etc.)
  for (const key of FILTER_KEYS) {
    const val = searchParams.get(key);
    if (val && val.trim()) {
      merged[key] = val.trim();
    }
  }

  // 3. Primary source of truth: single-segment encoded path (/explorer--<base64url>)
  if (pathname.startsWith(EXPLORER_PREFIX)) {
    const token = pathname.slice(EXPLORER_PREFIX.length);
    const decoded = fromBase64Url(token);
    if (decoded) {
      try {
        const parsed = JSON.parse(decoded) as Record<string, unknown>;
        Object.assign(merged, normalizeFilters(parsed));
      } catch {
        // Ignore malformed token
      }
    }
  }

  return {
    search: merged.search ?? '',
    hostname: merged.hostname ?? '',
    src: merged.src ?? '',
    dst: merged.dst ?? '',
    rcode: merged.rcode ?? '',
    qtype: merged.qtype ?? '',
    proto: merged.proto ?? '',
    activity: merged.activity ?? '',
  };
}
