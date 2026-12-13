import { configDefaults, defineConfig } from 'vitest/config'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide'
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit'

// GitHub Pages project subpath. Read the real repo name; do not guess.
export default defineConfig({
  base: '/crypto-lab-entropy-collapse/',
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'entropy-collapse-python-kit.zip',
      prefix: 'entropy-collapse-python-kit',
    }),
  ],
  worker: { format: 'es' },
  build: {
    target: 'es2022',
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  },
  test: {
    environment: 'node',
    // Only collect unit tests; keep Playwright specs in e2e/ out of Vitest.
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
  },
})
