import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  test: {
    environment: 'jsdom',
    pool: 'vmThreads',
    maxWorkers: 1,
    fileParallelism: false,
    globals: true,
    setupFiles: './src/test/setup.ts',
    css: true,
  },
});
