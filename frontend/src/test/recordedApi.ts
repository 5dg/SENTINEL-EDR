import { vi } from 'vitest';
import recorded from './recorded-api.json';

export const analystToken = 'analyst-secret';
export type Bodies = Record<string, unknown>;
type Interceptor = (path: string) => Response | Promise<Response> | undefined;

export function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

export function hostNamed(hostname: string) {
  return recorded['/api/v1/hosts'].find((host) => host.hostname === hostname)!;
}

export function recordedBodies(): Bodies {
  return structuredClone(recorded);
}

export function serveApi(bodies: Bodies = recordedBodies()) {
  const interceptor: { current?: Interceptor } = {};
  const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input);
    const intercepted = interceptor.current?.(path);
    if (intercepted) return intercepted;
    if (new Headers(init?.headers).get('Authorization') !== `Bearer ${analystToken}`) return json({ error: 'unauthorized' }, 401);
    return path in bodies ? json(bodies[path]) : json({ error: 'not found' }, 404);
  });
  vi.stubGlobal('fetch', fetcher);
  return { fetcher, bodies, intercept: (next?: Interceptor) => { interceptor.current = next; } };
}
