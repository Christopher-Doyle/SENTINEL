import { expect, type Page } from '@playwright/test';

/** Test-only token for the disposable e2e server (see scripts/e2e_server.py). */
export const E2E_TOKEN = process.env.E2E_TOKEN ?? 'e2e-owner-token-0123456789-abcdefghijkl';

/** Saved owner session, created once by auth.setup.ts (the login limiter allows 5 attempts a minute). */
export const OWNER_STATE = 'e2e/.auth/owner.json';

/** A browser context with no stored session, for tests that exercise sign-in itself. */
export const ANONYMOUS = { cookies: [], origins: [] };

/** Sign in through the login form. */
export async function signInWithToken(page: Page, token = E2E_TOKEN): Promise<void> {
  await page.goto('/');
  await page.getByLabel('Access token').fill(token);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

/** Open the dashboard with the stored owner session. */
export async function openApp(page: Page, path = '/'): Promise<void> {
  await page.goto(path);
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible();
}

/** Follow a link in the main sidebar navigation (pages contain links with the same names). */
export async function navTo(page: Page, name: string): Promise<void> {
  await page
    .getByRole('navigation', { name: 'Main' })
    .getByRole('link', { name: new RegExp(`^${name}`) })
    .click();
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
}

/** Make a JSON API call from inside the signed-in page (uses its cookies and CSRF token). */
export async function apiCall<T>(page: Page, path: string, method = 'GET', body?: unknown): Promise<T> {
  return page.evaluate(
    async ({ path, method, body }) => {
      const csrf = document.cookie
        .split('; ')
        .find((c) => c.startsWith('sentinel_csrf='))
        ?.split('=')[1];
      const res = await fetch(path, {
        method,
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', ...(csrf ? { 'X-CSRF-Token': csrf } : {}) },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return (await res.json()) as T;
    },
    { path, method, body },
  );
}
