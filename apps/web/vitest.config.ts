import path from 'node:path';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json-summary'],
      include: ['src/lib/**/*.ts', 'src/app/api/**/*.ts'],
      exclude: ['src/**/__tests__/**'],
      // Floor, not a target: just under the 2026-12-24 baseline
      // (lines 45.6 / statements 43.4 / functions 46.6 / branches 41.7) so
      // coverage cannot silently regress. Raise as route tests land.
      thresholds: { lines: 43, functions: 44, branches: 39, statements: 41 },
    },
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
});
