import { expect, test as setup } from '@playwright/test';
import { OWNER_STATE, signInWithToken } from './helpers';

setup('sign in as the owner once and keep the session', async ({ page }) => {
  await signInWithToken(page);
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
  await page.context().storageState({ path: OWNER_STATE });
});
