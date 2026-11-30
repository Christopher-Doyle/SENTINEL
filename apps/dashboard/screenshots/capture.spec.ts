import { expect, test, type Page } from '@playwright/test';
import { apiCall, navTo, signInWithToken } from '../e2e/helpers';

/**
 * Captures the README screenshots from a real run: the disposable e2e server
 * (fresh test database) replays the seeded synthetic demo, imports the bundled
 * samples, and an analyst takes the critical incident into investigation.
 * Run with: npm run screenshots   (writes docs/screenshots/*.png)
 */
const OUT = '../../docs/screenshots';

async function shot(page: Page, name: string): Promise<void> {
  const dismiss = page.getByRole('button', { name: 'Dismiss notification' });
  while ((await dismiss.count()) > 0) await dismiss.first().click();
  await page.waitForLoadState('networkidle');
  await expect(page.locator('.skeleton')).toHaveCount(0, { timeout: 15_000 });
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: `${OUT}/${name}.png` });
}

test('capture README screenshots', async ({ page }) => {
  test.setTimeout(180_000);
  await signInWithToken(page);
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
  await shot(page, '00-empty-overview');

  await apiCall(page, '/api/v1/replay/start', 'POST', { scenario: 'full-demo', seed: 42, speed: 30 });
  await expect
    .poll(async () => (await apiCall<{ current: unknown }>(page, '/api/v1/replay')).current, { timeout: 90_000 })
    .toBeNull();
  for (const filename of ['sample-auth.jsonl', 'sample-host-activity.csv']) {
    await apiCall(page, '/api/v1/sources/import-local', 'POST', { filename, consent: true });
  }
  await expect
    .poll(
      async () =>
        (await apiCall<{ status: string }[]>(page, '/api/v1/sources/imports')).every((j) =>
          ['completed', 'failed'].includes(j.status),
        ),
      { timeout: 60_000 },
    )
    .toBe(true);

  await page.goto('/incidents?origin=demo');
  await page.getByRole('link', { name: 'Successful login for liam.chen after password guessing' }).click();
  await page.getByRole('button', { name: 'Acknowledge', exact: true }).click();
  await expect(page.getByText('Incident acknowledged.')).toBeVisible();
  await page.getByRole('button', { name: 'Assign' }).click();
  await page.getByRole('dialog', { name: 'Assign incident' }).getByLabel('Assignee').fill('analyst.one');
  await page.getByRole('dialog', { name: 'Assign incident' }).getByRole('button', { name: 'Assign' }).click();
  await page.getByRole('button', { name: 'Start investigating' }).click();
  await expect(page.getByText('Incident investigating.')).toBeVisible();
  const incidentUrl = page.url();

  await navTo(page, 'Overview');
  await expect(page.getByRole('heading', { name: 'Signal trace' })).toBeVisible();
  await shot(page, '01-overview');

  await page.goto(incidentUrl);
  await expect(page.getByText(/How the score of \d+ was built/).first()).toBeVisible();
  await shot(page, '02-incident-investigation');
  await page
    .getByRole('article', { name: /Password guessing against liam\.chen/ })
    .getByText(/Evidence: \d+ events/)
    .click();
  await page.getByRole('article', { name: /Password guessing against liam\.chen/ }).scrollIntoViewIfNeeded();
  await shot(page, '03-detection-evidence');

  await navTo(page, 'Incidents');
  await shot(page, '04-incidents');
  await navTo(page, 'Live events');
  await shot(page, '05-live-events');
  await navTo(page, 'Detection rules');
  await shot(page, '06-detection-rules');
  await navTo(page, 'Data sources');
  await shot(page, '07-data-sources');
  await page.goto(`/reports?incident=${incidentUrl.split('/').pop()}`);
  await page.getByRole('button', { name: 'Preview' }).click();
  await expect(page.getByLabel('Report preview')).toContainText('# Incident report');
  await shot(page, '08-report');
  await navTo(page, 'System health');
  await shot(page, '09-system-health');

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Signal trace' })).toBeVisible();
  await shot(page, '10-mobile-overview');
});
