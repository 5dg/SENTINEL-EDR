import { loadEnv } from 'vite';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  const target = loadEnv(mode, process.cwd(), 'SENTINEL_API_').SENTINEL_API_TARGET || 'http://127.0.0.1:8080';
  return {
    plugins: [react()],
    server: {
      proxy: {
        '/api': {
          target,
          configure: (proxy) => {
            proxy.on('error', (_error, _request, response) => {
              if ('writeHead' in response && !response.headersSent) response.writeHead(502, { 'Content-Type': 'application/json' }).end(JSON.stringify({ error: `cannot reach ${target}` }));
            });
          },
        },
      },
    },
    test: {
      environment: 'jsdom',
      pool: 'vmThreads',
      maxWorkers: 1,
      fileParallelism: false,
      globals: true,
      setupFiles: './src/test/setup.ts',
      css: true,
    },
  };
});
