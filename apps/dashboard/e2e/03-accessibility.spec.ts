import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { ANONYMOUS, openApp } from './helpers';

const PAGES = ['/', '/events', '/detections', '/incidents', '/rules', '/data', '/reports', '/system'];

test.describe('accessibility', () => {
  test('sign-in page has no serious or critical axe violations', async ({ browser }) => {
    const context = await browser.newContext({ storageState: ANONYMOUS, colorScheme: 'dark' });
    const page = await context.newPage();
    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'Sign in to the workstation' })).toBeVisible();
    const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
    expect(serious, JSON.stringify(serious.map((v) => [v.id, v.nodes.map((n) => n.target)]), null, 2)).toEqual([]);
    await context.close();
  });

  for (const path of PAGES) {
    test(`${path} has no serious or critical axe violations`, async ({ page }) => {
      await openApp(page, path);
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
      await page.waitForLoadState('networkidle');
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
      const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
      expect(serious, JSON.stringify(serious.map((v) => [v.id, v.nodes.map((n) => n.target)]), null, 2)).toEqual(
        [],
      );
    });
  }

  test('incident investigation has no serious or critical axe violations', async ({ page }) => {
    await openApp(page, '/incidents?status=all');
    await page.getByRole('link', { name: /Successful login for liam\.chen/ }).first().click();
    await expect(page.getByRole('heading', { name: 'Detections' })).toBeVisible();
    const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
    expect(serious, JSON.stringify(serious.map((v) => [v.id, v.nodes.map((n) => n.target)]), null, 2)).toEqual([]);
  });

  test('keyboard users can skip to content and navigate', async ({ page }) => {
    await openApp(page);
    await page.keyboard.press('Tab');
    const skip = page.getByRole('link', { name: 'Skip to content' });
    await expect(skip).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/#main$/);
    await page.goto('/');
    await page.getByRole('link', { name: 'Incidents' }).focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('heading', { level: 1, name: 'Incidents' })).toBeVisible();
  });

  test('mobile layout uses a navigation drawer', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await openApp(page);
    const nav = page.getByRole('navigation', { name: 'Main' });
    await expect(nav.getByRole('link', { name: 'Detections' })).not.toBeInViewport();
    await page.getByRole('button', { name: 'Open navigation' }).click();
    await expect(nav.getByRole('link', { name: 'Detections' })).toBeInViewport();
    await nav.getByRole('link', { name: 'Detections' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Detections' })).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow).toBeLessThanOrEqual(1);
  });
});
