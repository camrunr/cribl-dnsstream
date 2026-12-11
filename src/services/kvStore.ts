/**
 * App-scoped Cribl KV Store client.
 * Never uses localStorage / sessionStorage / IndexedDB (unreliable in sandboxed iframes).
 */

function getApiBase(): string {
  return window.CRIBL_API_URL ?? '/api/v1';
}

function encodeKvKey(key: string): string {
  return key
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
}

export async function kvGet<T>(key: string): Promise<T | null> {
  try {
    const res = await fetch(`${getApiBase()}/kvstore/${encodeKvKey(key)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (res.status === 404) return null;
    if (!res.ok) return null;
    const text = await res.text();
    if (!text) return null;
    try {
      const parsed = JSON.parse(text) as unknown;
      // Cribl KV store may return { value: ... } or raw JSON depending on version
      if (parsed && typeof parsed === 'object' && 'value' in parsed && Object.keys(parsed).length === 1) {
        const inner = (parsed as { value: unknown }).value;
        if (typeof inner === 'string') {
          try {
            return JSON.parse(inner) as T;
          } catch {
            return inner as T;
          }
        }
        return inner as T;
      }
      return parsed as T;
    } catch {
      return null;
    }
  } catch {
    return null;
  }
}

export async function kvSet<T>(key: string, value: T): Promise<boolean> {
  try {
    const res = await fetch(`${getApiBase()}/kvstore/${encodeKvKey(key)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(value),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function kvDelete(key: string): Promise<boolean> {
  try {
    const res = await fetch(`${getApiBase()}/kvstore/${encodeKvKey(key)}`, {
      method: 'DELETE',
    });
    return res.ok || res.status === 404;
  } catch {
    return false;
  }
}
