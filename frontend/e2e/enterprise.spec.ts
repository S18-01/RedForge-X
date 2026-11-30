import { test, expect } from '@playwright/test';

test('homepage and enterprise controls render', async ({ page }) => {
  await page.goto('/?tab=workbench');
  await expect(page.getByText('Cloud Risk & Decision Lab')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Run simulation', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Optimize actions' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Analyze cloud inventory' })).toBeVisible();
});

test('simulation renders mock results without contacting real API', async ({ page }) => {
  await page.route('**/api/enterprise/simulation', async route => {
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ synthetic: true, probability: 0.31, test_marker: 'browser-smoke' }) });
  });
  await page.goto('/?tab=workbench');
  await page.getByRole('button', { name: 'Run simulation', exact: true }).click();
  await expect(page.getByText('browser-smoke', { exact: false })).toBeVisible();
});

test('invalid probabilities show a useful error without network request', async ({ page }) => {
  let requests = 0;
  await page.route('**/api/enterprise/simulation', async route => { requests++; await route.abort(); });
  await page.goto('/?tab=workbench');
  await page.getByLabel('Step probabilities (comma separated)').fill('1.5, 0.3');
  await page.getByRole('button', { name: 'Run simulation', exact: true }).click();
  await expect(page.locator('section').filter({ hasText: 'Cloud Risk & Decision Lab' }).locator('p[role="alert"]')).toContainText('Probabilities must be between 0 and 1');
  expect(requests).toBe(0);
});

test('enterprise API errors are visible to users', async ({ page }) => {
  await page.route('**/api/enterprise/optimize', async route => {
    await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ detail: 'Test backend unavailable' }) });
  });
  await page.goto('/?tab=workbench');
  await page.getByRole('button', { name: 'Optimize actions' }).click();
  await expect(page.locator('section').filter({ hasText: 'Cloud Risk & Decision Lab' }).locator('p[role="alert"]')).toContainText('Test backend unavailable');
});

test('unknown enterprise operation is not proxied', async ({ request }) => {
  const response = await request.post('/api/enterprise/unknown-operation', { data: {} });
  expect(response.status()).toBe(404);
});
