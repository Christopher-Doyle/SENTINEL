import { expect, test } from '@playwright/test';
import { apiCall, navTo, openApp } from './helpers';

interface AuditPage {
  items: { action: string; target_type: string | null; target_id: string | null; details: Record<string, unknown> }[];
}

/**
 * The complete analyst workflow from the project brief, driven through the UI:
 *  1 start the application  2 load synthetic telemetry  3 process and validate events
 *  4 trigger detection rules  5 generate correlated incidents  6 display findings
 *  7 investigate an incident  8 review its evidence  9 update its status
 * 10 generate a report  11 verify the audit records.
 */
test('analyst workflow: replay to resolved incident, report and audit trail', async ({ page }) => {
  await test.step('1. start the application (signed in by auth.setup.ts)', async () => {
    const health = await page.request.get('/health/ready');
    expect(health.ok()).toBeTruthy();
    await openApp(page);
    await expect(page.getByRole('heading', { name: 'No telemetry yet' })).toBeVisible();
  });

  await test.step('2. load synthetic telemetry with the seeded demo replay', async () => {
    await page.getByRole('button', { name: 'Run demo replay' }).click();
    await expect(page.getByText(/Demo replay started/)).toBeVisible();
    await navTo(page, 'Data sources');
    await expect(page.getByText(/events emitted/)).toBeVisible();
    // Replay finishes in seconds at 4x; the panel returns to the start form.
    await expect(page.getByRole('button', { name: 'Start replay' })).toBeVisible({ timeout: 60_000 });
    await expect(page.getByText('401/401', { exact: false })).toBeVisible();
  });

  await test.step('3. process and validate events, including malformed rows', async () => {
    await page.getByLabel(/I am authorised to import/).check();
    const row = page.getByRole('listitem').filter({ hasText: 'sample-auth.jsonl' });
    await row.getByRole('button', { name: 'Import' }).click();
    await expect(page.getByText('sample-auth.jsonl queued for import.')).toBeVisible();
    const history = page.getByRole('region', { name: 'Import history' });
    const job = history.getByRole('row').filter({ hasText: 'sample-auth.jsonl' });
    await expect(job.getByRole('cell', { name: 'completed' })).toBeVisible({ timeout: 30_000 });
    await job.getByRole('button', { name: 'sample-auth.jsonl' }).click();
    const drawer = page.getByRole('dialog', { name: 'sample-auth.jsonl' });
    await expect(drawer.getByText('Rejected rows')).toBeVisible();
    await expect(drawer.getByRole('row')).not.toHaveCount(0);
    await page.keyboard.press('Escape');
    await expect(drawer).toBeHidden();
  });

  await test.step('4. detection rules fired with explanations', async () => {
    await navTo(page, 'Detections');
    for (const rule of ['ST-R001', 'ST-R002', 'ST-R003', 'ST-R004']) {
      await expect(page.getByRole('main').getByRole('table').getByText(rule).first()).toBeVisible();
    }
  });

  let incidentUrl = '';
  await test.step('5. correlated incidents were generated', async () => {
    await navTo(page, 'Incidents');
    // sample-auth.jsonl (step 3) holds the same pattern; follow the synthetic replay's incident.
    await page.getByLabel('Origin').selectOption('demo');
    await expect(page).toHaveURL(/origin=demo/);
    const critical = page.getByRole('link', { name: 'Successful login for liam.chen after password guessing' });
    // The URL changes before the filtered list arrives; until then the imported incident with the
    // same title is still listed, so wait for exactly one match.
    await expect(critical).toHaveCount(1);
    await expect(critical).toBeVisible();
    const row = page.getByRole('row').filter({ has: critical });
    await expect(row.getByText('critical')).toBeVisible();
    await expect(row.getByText('ST-R001 ST-R002 ST-R003')).toBeVisible();
    incidentUrl = (await critical.getAttribute('href')) ?? '';
    expect(incidentUrl).toMatch(/^\/incidents\/[0-9a-f-]{36}$/);
  });

  await test.step('6. findings are displayed on the dashboard', async () => {
    await navTo(page, 'Overview');
    const kpis = page.getByRole('region', { name: 'Key figures' });
    await expect(kpis.getByText('Events stored')).toBeVisible();
    await expect(kpis.getByRole('link', { name: /Critical and high/ }).locator('.kpi-value')).not.toHaveText('0');
    await expect(page.getByRole('heading', { name: 'Signal trace' })).toBeVisible();
    await expect(page.getByText('Synthetic lab data').first()).toBeVisible();
    await page.getByRole('button', { name: 'Show data table' }).first().click();
    await expect(page.getByRole('table', { name: /Events and detections per interval/ })).toBeVisible();
  });

  await test.step('7. investigate the critical incident', async () => {
    await page.goto(incidentUrl);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Successful login for liam.chen after password guessing',
    );
    await expect(page.getByText('Rule thresholds (v1)').first()).toBeVisible();
    await expect(page.getByText(/How the score of \d+ was built/).first()).toBeVisible();
  });

  await test.step('8. review supporting evidence', async () => {
    const card = page.getByRole('article', { name: /Password guessing against liam\.chen/ });
    await card.getByText(/Evidence: 8 events/).click();
    await card.getByRole('button').filter({ hasText: /^\d\d:\d\d:\d\d$/ }).first().click();
    const drawer = page.getByRole('dialog', { name: 'Event' });
    await expect(drawer.getByText('auth.failure')).toBeVisible();
    await drawer.getByRole('tab', { name: 'Raw record' }).click();
    await expect(drawer.locator('pre')).toContainText('liam.chen');
    await page.keyboard.press('Escape');
    await expect(drawer).toBeHidden();
  });

  await test.step('9. update its status through the guarded workflow', async () => {
    await page.getByRole('button', { name: 'Acknowledge', exact: true }).click();
    await expect(page.getByText('Incident acknowledged.')).toBeVisible();
    await page.getByRole('button', { name: 'Assign' }).click();
    const assign = page.getByRole('dialog', { name: 'Assign incident' });
    await assign.getByLabel('Assignee').fill('analyst.one');
    await assign.getByRole('button', { name: 'Assign' }).click();
    await expect(page.getByText('Assigned to analyst.one.')).toBeVisible();
    await page.getByRole('button', { name: 'Start investigating' }).click();
    await expect(page.getByText('Incident investigating.')).toBeVisible();

    await page.getByRole('button', { name: 'Resolve', exact: true }).click();
    const resolve = page.getByRole('dialog', { name: 'Resolve incident' });
    await resolve.getByRole('button', { name: 'Resolve' }).click();
    await expect(resolve.getByText('Choose how this incident was resolved.')).toBeVisible();
    await expect(resolve.getByText('A note is required.')).toBeVisible();
    await resolve.getByLabel('Resolution').selectOption('true_positive');
    await resolve.getByLabel('Note').fill('Synthetic scenario confirmed: guessing then success from the same IP.');
    await resolve.getByRole('button', { name: 'Resolve' }).click();
    await expect(page.getByText('Incident resolved.')).toBeVisible();
    await expect(page.getByText('True positive')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Reopen' })).toBeVisible();
    await expect(page.getByRole('region', { name: 'Analyst activity' }).getByText('Synthetic scenario confirmed')).toBeVisible();
    await expect(page.getByRole('region', { name: 'Timeline' }).getByText('Synthetic scenario confirmed')).toBeVisible();
  });

  await test.step('10. generate a masked report', async () => {
    await page.getByRole('link', { name: 'Export report' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Reports' })).toBeVisible();
    await page.getByRole('button', { name: 'Preview' }).click();
    const preview = page.getByLabel('Report preview');
    await expect(preview).toContainText('# Incident report');
    await expect(preview).toContainText('true\\_positive');
    await expect(preview).not.toContainText('liam.chen');
    await expect(preview).not.toContainText('203.0.113.66');
    const download = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download' }).click();
    expect((await download).suggestedFilename()).toMatch(/^sentinel-incident-[0-9a-f]{8}-masked\.md$/);
  });

  await test.step('11. the audit log records the analyst actions', async () => {
    await navTo(page, 'System health');
    const audit = page.getByRole('region', { name: 'Audit log' });
    for (const action of ['report.exported', 'incident.updated', 'import.queued', 'replay.started', 'session.login']) {
      await expect(audit.getByRole('cell', { name: action, exact: true }).first()).toBeVisible();
    }
    const id = incidentUrl.split('/').pop();
    const updates = await apiCall<AuditPage>(page, '/api/v1/audit?action=incident.updated&limit=50');
    const mine = updates.items.filter((a) => a.target_id === id);
    expect(mine.length).toBeGreaterThanOrEqual(4);
  });
});

test('replaying the same scenario and seed is idempotent', async ({ page }) => {
  await openApp(page);
  const before = await apiCall<{ totals: { events: number } }>(page, '/api/v1/stats/overview');
  await navTo(page, 'Data sources');
  await page.getByRole('combobox', { name: 'Speed' }).selectOption('30');
  await page.getByRole('button', { name: 'Start replay' }).click();
  await expect(page.getByText(/Replay started/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Start replay' })).toBeVisible({ timeout: 60_000 });
  const after = await apiCall<{ totals: { events: number } }>(page, '/api/v1/stats/overview');
  expect(after.totals.events).toBe(before.totals.events);
});
