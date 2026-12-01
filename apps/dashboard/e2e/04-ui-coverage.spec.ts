import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { apiCall, navTo, openApp } from './helpers';

/*
 * Runs after 01-workflow (which replays the demo and imports sample-auth.jsonl), so every
 * panel has data. The purge test deletes imported data, so it stays last in this file.
 */

interface RuleDetail {
  id: string;
  version: number;
  enabled: boolean;
  severity: string;
  config: Record<string, number | boolean>;
}

const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'];

async function seriousViolations(page: Page) {
  const results = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
  return results.violations
    .filter((v) => v.impact === 'serious' || v.impact === 'critical')
    .map((v) => [v.id, v.nodes.map((n) => [n.target, n.failureSummary])]);
}

test('overview shows every panel, each chart with a table alternative', async ({ page }) => {
  await openApp(page);
  const main = page.getByRole('main');
  for (const heading of [
    'Signal trace',
    'Recent incidents',
    'Severity distribution',
    'Latest detections',
    'Ingestion and pipeline',
    'Detections by rule',
  ]) {
    await expect(main.getByRole('heading', { level: 2, name: heading })).toBeVisible();
  }
  const kpis = page.getByRole('region', { name: 'Key figures' });
  await expect(kpis.getByRole('link')).not.toHaveCount(0);
  await expect(page.getByRole('img', { name: /^Active incidents:/ })).toBeVisible();
  await expect(page.getByRole('img', { name: /^All detections:/ })).toBeVisible();

  // Each chart offers its data as a table.
  const toggles = page.getByRole('button', { name: 'Show data table' });
  const count = await toggles.count();
  expect(count).toBeGreaterThanOrEqual(2);
  for (let i = 0; i < count; i++) await toggles.first().click();
  await expect(page.getByRole('table', { name: /Events and detections per interval/ })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Show chart' })).toHaveCount(count);

  // The time range switch re-queries without leaving the page.
  await page.getByRole('group', { name: 'Time range' }).getByRole('button', { name: '7 days' }).click();
  await expect(page.getByText(/last 7 days/)).toBeVisible();
});

test('a change made elsewhere reaches the open page over the live stream', async ({ page }) => {
  await openApp(page, '/rules?rule=ST-R003');
  await expect(page.locator('.live-pill')).toHaveText('Live');
  const card = page.getByRole('navigation', { name: 'Detection rules' }).getByRole('button', { name: /ST-R003/ });
  const before = await apiCall<RuleDetail>(page, '/api/v1/rules/ST-R003');
  await expect(card).toContainText(`Version ${before.version}`);

  // Mark this document: a full reload would clear the marker.
  await page.evaluate(() => ((window as unknown as { __noReload: boolean }).__noReload = true));
  const updated = await apiCall<RuleDetail>(page, '/api/v1/rules/ST-R003', 'PUT', {
    version: before.version,
    severity: before.severity === 'low' ? 'medium' : 'low',
    note: 'Live update check from the end-to-end suite.',
  });
  expect(updated.version).toBe(before.version + 1);

  await expect(card).toContainText(`Version ${updated.version}`);
  await expect(card.locator('.sev')).toHaveText(updated.severity);
  expect(await page.evaluate(() => (window as unknown as { __noReload?: boolean }).__noReload)).toBe(true);

  await apiCall(page, '/api/v1/rules/ST-R003', 'PUT', { version: updated.version, severity: before.severity });
});

test('rules can be validated, dry run, toggled and saved as new versions', async ({ page }) => {
  await openApp(page, '/rules');
  await page.getByRole('navigation', { name: 'Detection rules' }).getByRole('button', { name: /ST-R001/ }).click();
  await expect(page).toHaveURL(/rule=ST-R001/);
  const start = await apiCall<RuleDetail>(page, '/api/v1/rules/ST-R001');
  const threshold = page.getByLabel(/^Threshold/);
  const save = page.getByRole('button', { name: 'Save new version' });
  await expect(save).toBeDisabled();

  await test.step('out-of-range input is caught before it is sent', async () => {
    await threshold.fill('1');
    await expect(page.getByText('Minimum is 2.')).toBeVisible();
    await expect(threshold).toHaveAttribute('aria-invalid', 'true');
    await expect(save).toBeDisabled();
    await expect(page.getByRole('button', { name: 'Dry run on demo scenario' })).toBeDisabled();
  });

  await test.step('a dry run evaluates the demo scenario and stores nothing', async () => {
    const before = await apiCall<{ totals: { detections: number } }>(page, '/api/v1/stats/overview');
    await threshold.fill('4');
    await page.getByRole('button', { name: 'Dry run on demo scenario' }).click();
    const result = page.getByRole('region', { name: 'Dry run result' });
    await expect(result.getByText(/synthetic events evaluated, nothing stored/)).toBeVisible();
    await expect(result.getByRole('row')).not.toHaveCount(0);
    const after = await apiCall<{ totals: { detections: number } }>(page, '/api/v1/stats/overview');
    expect(after.totals.detections).toBe(before.totals.detections);

    await threshold.fill('1000');
    await page.getByRole('button', { name: 'Dry run on demo scenario' }).click();
    await expect(result.getByText('No detections with these settings')).toBeVisible();
  });

  await test.step('disabling the rule saves a new revision', async () => {
    await threshold.fill(String(start.config.threshold));
    await page.locator('label.switch').click();
    await expect(page.locator('label.switch')).toHaveText('Disabled');
    await page.getByLabel('Change note (optional)').fill('Paused for the end-to-end check.');
    await save.click();
    await expect(page.getByText(`ST-R001 saved as version ${start.version + 1}.`, { exact: false })).toBeVisible();
    const history = page.getByRole('region', { name: 'Revision history' });
    const row = history.getByRole('row').filter({ hasText: `v${start.version + 1}` });
    await expect(row.getByText('off')).toBeVisible();
    await expect(row.getByText('Paused for the end-to-end check.')).toBeVisible();
    const card = page.getByRole('navigation', { name: 'Detection rules' }).getByRole('button', { name: /ST-R001/ });
    await expect(card).toContainText('Disabled');
  });

  await test.step('re-enabling restores the rule', async () => {
    await page.locator('label.switch').click();
    await expect(page.locator('label.switch')).toHaveText('Enabled');
    await save.click();
    await expect(page.getByText(`ST-R001 saved as version ${start.version + 2}.`, { exact: false })).toBeVisible();
    const now = await apiCall<RuleDetail>(page, '/api/v1/rules/ST-R001');
    expect(now.enabled).toBe(true);
    expect(now.config).toEqual(start.config);
  });
});

test.describe('light theme accessibility', () => {
  test.use({ colorScheme: 'light' });
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('sentinel-theme', 'light'));
  });

  for (const path of ['/', '/events', '/detections', '/incidents', '/rules', '/data', '/reports', '/system']) {
    test(`${path} has no serious or critical axe violations in the light theme`, async ({ page }) => {
      await openApp(page, path);
      await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
      await page.waitForLoadState('networkidle');
      const serious = await seriousViolations(page);
      expect(serious, JSON.stringify(serious, null, 2)).toEqual([]);
    });
  }

  test('the theme switch persists across visits', async ({ page }) => {
    await openApp(page);
    await page.getByRole('button', { name: /Switch to dark theme/ }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    expect(await page.evaluate(() => window.localStorage.getItem('sentinel-theme'))).toBe('dark');
  });
});

test('purging data needs the exact typed confirmation and is audited', async ({ page }) => {
  await openApp(page);
  await navTo(page, 'Data sources');
  const before = await apiCall<{ totals: { events: number } }>(page, '/api/v1/stats/overview');
  await page.getByRole('button', { name: 'Delete imported data' }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete imported data?' });
  const confirm = dialog.getByRole('button', { name: 'Delete permanently' });
  const input = dialog.getByLabel(/Type PURGE IMPORTED to confirm/);
  await expect(confirm).toBeDisabled();

  await input.fill('purge imported');
  await expect(confirm).toBeDisabled();
  await input.fill('PURGE DEMO');
  await expect(confirm).toBeDisabled();

  // Cancelling deletes nothing.
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(dialog).toBeHidden();
  const unchanged = await apiCall<{ totals: { events: number } }>(page, '/api/v1/stats/overview');
  expect(unchanged.totals.events).toBe(before.totals.events);

  await page.getByRole('button', { name: 'Delete imported data' }).click();
  await input.fill('PURGE IMPORTED');
  await expect(confirm).toBeEnabled();
  await confirm.click();
  await expect(page.getByText(/^Deleted [\d,]+ events?, [\d,]+ detections? and [\d,]+ incidents?\.$/)).toBeVisible();
  await expect(dialog).toBeHidden();

  const imported = await apiCall<{ items: unknown[] }>(page, '/api/v1/events?origin=imported&limit=1');
  expect(imported.items).toHaveLength(0);
  const demo = await apiCall<{ items: unknown[] }>(page, '/api/v1/events?origin=demo&limit=1');
  expect(demo.items).toHaveLength(1);
  const audit = await apiCall<{ items: { details: Record<string, unknown> }[] }>(
    page,
    '/api/v1/audit?action=data.purged&limit=5',
  );
  expect(audit.items[0]?.details).toMatchObject({ scope: 'imported' });
});
