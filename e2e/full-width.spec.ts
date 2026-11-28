import { expect, test } from '@playwright/test';

test('the full-width seed describes the browser call and the distribution assumption', async ({ page }) => {
  await page.goto('.');
  const slider = page.locator('#entropy-slider');
  await slider.fill('0');
  const panel = page.locator('#entropy');
  await expect(panel.locator('.ks-figure')).toContainText('2^256');
  await expect(panel.locator('#entropy-readout')).toContainText('model assumes all 2^256 strings are equally likely');
  await expect(panel.locator('[aria-label="Observed values"]')).toContainText('crypto.getRandomValues supplied 32 bytes');
  await expect(panel.getByRole('button', {name: 'Run seed recovery'})).toBeDisabled();
  for (const [stop, bits] of [['2', '28'], ['4', '20']]) {
    await slider.fill(stop);
    await expect(panel).toContainText(`${bits}-bit model — whole-second clock + PID`);
  }
  await slider.fill('6');
  await expect(panel.locator('.ks-figure')).toContainText('16,384');
});
