import { defineConfig } from '@playwright/test';
import base from './playwright.config';

/** Captures docs/screenshots from a fresh demo run (npm run screenshots). */
export default defineConfig({
  ...base,
  testDir: './screenshots',
  retries: 0,
  reporter: [['list']],
  projects: [{ name: 'screenshots', use: { ...base.projects?.[1]?.use, storageState: undefined } }],
});
