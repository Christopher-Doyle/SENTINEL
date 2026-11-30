import { expect, test } from '@playwright/test';
import { ANONYMOUS, navTo, openApp, signInWithToken } from './helpers';

test.describe('signing in', () => {
  test.use({ storageState: ANONYMOUS });

  test('pages require a session and a wrong token is rejected', async ({ page }) => {
    await page.goto('/incidents');
    await expect(page.getByRole('heading', { name: 'Sign in to the workstation' })).toBeVisible();
    await page.getByLabel('Access token').fill('definitely-not-the-token-000000');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByText('Invalid access token.')).toBeVisible();
    const api = await page.request.get('/api/v1/incidents');
    expect(api.status()).toBe(401);
  });

  test('responses carry hardening headers and the session cookie is HttpOnly', async ({ page, context }) => {
    const res = await page.goto('/');
    const headers = res!.headers();
    expect(headers['content-security-policy']).toContain("script-src 'self'");
    expect(headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['x-frame-options']).toBe('DENY');
    await signInWithToken(page);
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
    const session = (await context.cookies()).find((c) => c.name === 'sentinel_session');
    expect(session?.httpOnly).toBe(true);
    expect(session?.sameSite).toBe('Strict');
  });
});

test.describe('security behaviour in the browser', () => {
  test('state changes without the CSRF token are refused', async ({ page }) => {
    await openApp(page);
    const status = await page.evaluate(async () => {
      const res = await fetch('/api/v1/replay/stop', { method: 'POST', credentials: 'same-origin' });
      return res.status;
    });
    expect(status).toBe(403);
  });

  test('hostile imported content renders as inert text', async ({ page }) => {
    const dialogs: string[] = [];
    page.on('dialog', async (d) => {
      dialogs.push(d.message());
      await d.dismiss();
    });
    await openApp(page);
    await navTo(page, 'Data sources');
    await page.getByLabel(/I am authorised to import/).check();
    await page.getByRole('listitem').filter({ hasText: 'hostile-content.jsonl' }).getByRole('button', { name: 'Import' }).click();
    const job = page.getByRole('region', { name: 'Import history' }).getByRole('row').filter({ hasText: 'hostile-content.jsonl' });
    await expect(job.getByRole('cell', { name: 'completed' })).toBeVisible({ timeout: 30_000 });

    await page.goto('/events?origin=imported&q=script');
    const actorCell = page.getByRole('cell', { name: "<script>alert('actor')</script>" });
    await expect(actorCell).toBeVisible();
    await actorCell.click();
    const drawer = page.getByRole('dialog', { name: 'Event' });
    await expect(drawer.locator('pre')).toContainText('<img src=x onerror=alert(document.cookie)>');
    expect(await page.locator('main img, [role=dialog] img').count()).toBe(0);

    await page.goto('/events?origin=imported&q=eve');
    await page.getByRole('cell', { name: 'eve' }).first().click();
    await page.getByRole('dialog', { name: 'Event' }).getByRole('tab', { name: 'Raw record' }).click();
    await expect(page.getByRole('dialog', { name: 'Event' }).locator('pre')).toContainText('[REDACTED]');
    expect(dialogs).toEqual([]);
  });

  test('invalid files are rejected with a clear message', async ({ page }) => {
    await openApp(page);
    await navTo(page, 'Data sources');
    await page.getByLabel(/I am authorised to import/).check();

    await page.locator('#import-file').setInputFiles({
      name: 'payload.exe',
      mimeType: 'application/octet-stream',
      buffer: Buffer.from('MZ\x90\x00'),
    });
    await expect(page.getByText('Only .jsonl, .ndjson or .csv files can be imported.')).toBeVisible();

    await page.locator('#import-file').setInputFiles({
      name: 'disguised.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01]),
    });
    await page.getByRole('button', { name: 'Upload and import' }).click();
    await expect(page.getByText(/The file content is binary, not text telemetry\./)).toBeVisible();
  });
});
