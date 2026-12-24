// @vitest-environment node
import { createServer as createHttpServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createServer, resolveConfig } from 'vite';

const configFile = 'vite.config.ts';
const cleanups: Array<() => unknown> = [];

afterEach(async () => {
  vi.unstubAllEnvs();
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

function listen(server: Server) {
  return new Promise<number>((resolve) => server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port)));
}

async function startDevServer(target: string) {
  vi.stubEnv('SENTINEL_API_TARGET', target);
  const dev = await createServer({ configFile, logLevel: 'silent', server: { host: '127.0.0.1', port: 0 } });
  cleanups.push(() => dev.close());
  await dev.listen();
  return `http://127.0.0.1:${(dev.httpServer!.address() as AddressInfo).port}`;
}

describe('development API proxy', () => {
  it('targets the default backend address', async () => {
    vi.stubEnv('SENTINEL_API_TARGET', '');
    const config = await resolveConfig({ configFile }, 'serve');
    expect(config.server.proxy?.['/api']).toMatchObject({ target: 'http://127.0.0.1:8080' });
  });

  it('forwards API requests and their token to the configured target', async () => {
    const backend = createHttpServer((request, response) => response.end(JSON.stringify({ url: request.url, authorization: request.headers.authorization })));
    cleanups.push(() => backend.close());
    const console = await startDevServer(`http://127.0.0.1:${await listen(backend)}`);
    const response = await fetch(`${console}/api/v1/hosts`, { headers: { Authorization: 'Bearer secret' } });
    expect(await response.json()).toEqual({ url: '/api/v1/hosts', authorization: 'Bearer secret' });
  });

  it('answers 502 when the backend is down', async () => {
    const unused = createHttpServer();
    const port = await listen(unused);
    await new Promise((resolve) => unused.close(resolve));
    const response = await fetch(`${await startDevServer(`http://127.0.0.1:${port}`)}/api/v1/hosts`);
    expect(response.status).toBe(502);
  });
});
