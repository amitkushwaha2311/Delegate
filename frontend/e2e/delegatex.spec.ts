import { expect, test } from '@playwright/test';

const BOOTSTRAP_TOKEN = process.env.E2E_BOOTSTRAP_TOKEN || '';

test.describe('DELEGATE-X Full-Stack Chromium E2E', () => {
  test('landing page, responsive layout, auth, IndexedDB reload, all 9 routes, rotation & revocation', async ({ page }) => {
    expect(BOOTSTRAP_TOKEN).not.toBe('');
    const pageErrors: string[] = [];
    const corsOrNetworkErrors: string[] = [];
    const unexpected5xx: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        if (text.includes('CORS') || text.includes('ERR_FAILED')) {
          corsOrNetworkErrors.push(text);
        }
      }
    });
    page.on('response', (res) => {
      if (res.status() >= 500 && res.status() !== 503) {
        unexpected5xx.push(`${res.status()} ${res.url()}`);
      }
    });

    // 1. Separate Intro (/intro) -> Main Website (/home) + Showreel Playback + Responsive Check
    await page.goto('/');
    await expect(page).toHaveURL(/\/intro$/);
    await expect(page.getByRole('img', { name: /DELEGATE-X animated geometric wordmark/i })).toBeVisible();
    await expect(page.locator('.dx-causal-nav')).toHaveCount(0);
    await expect(page.locator('#editorial-statement')).toHaveCount(0);
    await expect(page.locator('footer')).toHaveCount(0);

    const skipBtn = page.getByRole('button', { name: /Skip brand introduction/i });
    await expect(skipBtn).toBeVisible();
    await skipBtn.click();
    await expect(page).toHaveURL(/\/home$/);
    await expect(page.locator('.dx-causal-nav')).toBeVisible();
    await expect(page.locator('footer#platform-footer')).toBeVisible();
    await expect(page.getByText(/DELEGATION WITHOUT/i)).toBeVisible();
    await expect(page.getByText(/Documented Security Boundaries/i)).toBeVisible();

    const loadedImages = await page.evaluate(async () => {
      const imgs = Array.from(document.querySelectorAll('img'));
      await Promise.all(
        imgs.map((img) =>
          img.complete
            ? Promise.resolve()
            : new Promise((res) => {
                img.addEventListener('load', () => res(null), { once: true });
                img.addEventListener('error', () => res(null), { once: true });
              }),
        ),
      );
      return imgs.map((i) => ({ src: i.getAttribute('src'), ok: i.complete && i.naturalWidth > 0 }));
    });
    expect(loadedImages.length).toBeGreaterThanOrEqual(4);
    for (const img of loadedImages) {
      expect(img.ok, `Image failed to load: ${img.src}`).toBe(true);
    }

    // Refreshing /home must stay on /home and not restart /intro
    await page.reload();
    await expect(page).toHaveURL(/\/home$/);
    await expect(page.getByText(/DELEGATION WITHOUT/i)).toBeVisible();

    const showreelStats = await page.evaluate(async () => {
      const vid = document.querySelector('video.dx-showreel-player') as HTMLVideoElement | null;
      if (!vid) return null;
      if (vid.readyState < 2) {
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, 4000);
          vid.addEventListener('loadeddata', () => { clearTimeout(timer); resolve(null); }, { once: true });
        });
      }
      return {
        src: vid.currentSrc || vid.src,
        readyState: vid.readyState,
        paused: vid.paused,
        width: vid.videoWidth,
        height: vid.videoHeight,
        duration: vid.duration,
      };
    });
    expect(showreelStats).not.toBeNull();
    expect(showreelStats!.readyState).toBeGreaterThanOrEqual(2);
    expect(showreelStats!.width).toBe(1920);
    expect(showreelStats!.height).toBe(1080);
    expect(showreelStats!.duration).toBeGreaterThanOrEqual(15);

    const shotDir = process.env.E2E_SCREENSHOT_DIR || '';
    for (const vp of [
      { width: 1440, height: 900 },
      { width: 1280, height: 800 },
      { width: 768, height: 1024 },
      { width: 390, height: 844 },
      { width: 375, height: 812 },
    ]) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth > window.innerWidth,
      );
      expect(overflow, `Landing overflow at ${vp.width}x${vp.height}`).toBe(false);
    }
    if (shotDir) {
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.screenshot({ path: `${shotDir}/landing-desktop-1440.png` });
      await page.setViewportSize({ width: 390, height: 844 });
      await page.screenshot({ path: `${shotDir}/landing-mobile-390.png` });
    }
    await page.setViewportSize({ width: 1280, height: 800 });

    // 2. Bootstrap Enrollment (/app/auth) + IndexedDB Persistence Across Reload
    await page.goto('/app/auth');
    await page.getByLabel('Controller ID').fill('demo-org');
    await page.getByLabel('Single-Use Bootstrap Token').fill(BOOTSTRAP_TOKEN);
    await page.getByRole('button', { name: /Generate Ed25519 Key & Enroll/i }).click();

    await expect(page.getByText('AUTHENTICATED', { exact: true })).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText(/IndexedDB \(non-extractable CryptoKey\)/i)).toBeVisible();

    const storageLengths = await page.evaluate(() => ({
      ls: localStorage.length,
      ss: sessionStorage.length,
    }));
    expect(storageLengths.ls).toBe(0);
    expect(storageLengths.ss).toBe(0);

    // Reload page -> IndexedDB key recovers and re-verifies /auth/challenge -> /auth/verify
    await page.reload();
    await expect(page.getByText('AUTHENTICATED', { exact: true })).toBeVisible({ timeout: 15_000 });

    // 3. Dashboard (/app) + Idempotent Demo Seed
    await page.goto('/app');
    await expect(page.getByText('API ONLINE')).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: /Seed Demo Agents/i }).click();
    await expect(page.locator('.dx-stat-card', { hasText: 'Registered Agents' }).locator('strong')).toHaveText('2', { timeout: 10_000 });
    for (const vp of [
      { width: 1440, height: 900 },
      { width: 768, height: 1024 },
      { width: 390, height: 844 },
      { width: 375, height: 812 },
    ]) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth > window.innerWidth,
      );
      expect(overflow, `Dashboard overflow at ${vp.width}x${vp.height}`).toBe(false);
    }
    if (shotDir) {
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.screenshot({ path: `${shotDir}/dashboard-desktop-1440.png` });
      await page.setViewportSize({ width: 390, height: 844 });
      await page.screenshot({ path: `${shotDir}/dashboard-mobile-390.png` });
    }
    await page.setViewportSize({ width: 1280, height: 800 });

    // 4. Agents (/app/agents)
    await page.goto('/app/agents');
    await expect(page.getByText('org-root').first()).toBeVisible();
    await page.getByRole('button', { name: /Keys/i }).first().click();
    await expect(page.getByText(/Keys for org-root/i)).toBeVisible();

    // 5. Delegations (/app/delegations) — inspect tree & issue delegation with transfer:funds
    await page.goto('/app/delegations');
    await expect(page.getByText(/org-root → research-agent/i)).toBeVisible();
    await page.getByRole('button', { name: /Issue Delegation/i }).click();
    await page.getByLabel('Issuer Agent').selectOption('org-root');
    await page.getByLabel('Subject Agent').selectOption('research-agent');
    await page.getByLabel(/Capabilities/i).fill('read:docs, transfer:funds');
    await page.getByRole('dialog').getByRole('button', { name: /Issue Delegation/i }).click();
    await expect(page.getByText('transfer:funds').first()).toBeVisible({ timeout: 10_000 });

    // 6. Policy Engine (/app/policy) -> ALLOW, DENY, REQUIRE_APPROVAL
    await page.goto('/app/policy');
    await page.getByRole('button', { name: /New Policy Version/i }).click();
    await page.getByRole('button', { name: /Publish Policy Version/i }).click();
    await expect(page.getByText(/pol-default v1/i)).toBeVisible({ timeout: 10_000 });

    // Evaluate ALLOW (read:docs) using the second delegation (which has read:docs, transfer:funds)
    await page.getByLabel('Acting Agent').selectOption('research-agent');
    await page.getByLabel('Delegation').selectOption({ index: 2 });
    await page.getByLabel('Capability').fill('read:docs');
    await page.getByRole('button', { name: /Evaluate Policy/i }).click();
    await expect(page.getByRole('region', { name: 'Evaluation outcome' }).getByText('ALLOW', { exact: true })).toBeVisible();

    // Evaluate DENY (write:secrets)
    await page.getByLabel('Capability').fill('write:secrets');
    await page.getByRole('button', { name: /Evaluate Policy/i }).click();
    await expect(page.getByRole('region', { name: 'Evaluation outcome' }).getByText('DENY', { exact: true })).toBeVisible();

    // Evaluate REQUIRE_APPROVAL (transfer:funds)
    await page.getByLabel('Capability').fill('transfer:funds');
    await page.getByRole('button', { name: /Evaluate Policy/i }).click();
    await expect(page.getByRole('region', { name: 'Evaluation outcome' }).getByText('REQUIRE_APPROVAL', { exact: true })).toBeVisible();

    // 7. Human Approvals (/app/approvals)
    await page.goto('/app/approvals');
    await page.getByRole('button', { name: 'Inspect' }).first().click();
    await page.getByRole('button', { name: 'Approve' }).click();
    await page.getByRole('button', { name: 'Confirm APPROVED' }).click();
    await expect(page.getByRole('status', { name: '' }).filter({ hasText: 'APPROVED' }).first()).toBeVisible({ timeout: 10_000 });

    // 8. Runtime & Tools (/app/runtime)
    await page.goto('/app/runtime');
    await expect(page.getByText(/Subprocess isolation/i)).toBeVisible();
    await page.getByRole('button', { name: /Register Tool/i }).click();
    await page.getByRole('button', { name: /Register Tool Version/i }).click();
    await expect(page.getByText('doc-reader v1', { exact: true })).toBeVisible({ timeout: 10_000 });

    await page.getByRole('combobox', { name: 'Agent', exact: true }).selectOption('research-agent');
    await page.getByRole('combobox', { name: 'Delegation', exact: true }).selectOption({ index: 1 });
    await page.getByRole('combobox', { name: 'Tool', exact: true }).selectOption('doc-reader');
    await page.getByRole('button', { name: /Submit Proposal/i }).click();
    await expect(page.getByText('SUCCEEDED', { exact: true })).toBeVisible({ timeout: 15_000 });

    // 9. Audit (/app/audit)
    await page.goto('/app/audit');
    await expect(page.getByText('EXECUTION_SUCCEEDED')).toBeVisible({ timeout: 10_000 });

    // 10. Key Rotation (/app/auth) — rotate active key, verify new key persists across reload
    await page.goto('/app/auth');
    const initialKeyId = (await page.locator('.dx-list-row .dx-mono').first().textContent())?.trim() || '';
    expect(initialKeyId).not.toBe('');
    await page.locator('form').filter({ hasText: 'Enroll Additional / Rotate' }).getByLabel('Owner ID').fill('demo-org');
    await page.getByLabel('Rotate Previous Key ID (optional)').fill(initialKeyId);
    await page.getByRole('button', { name: /Enroll \/ Rotate Browser Key/i }).click();
    await expect(page.getByText(/Enrolled new controller key/i)).toBeVisible({ timeout: 10_000 });
    const rotatedKeyId = (await page.locator('.dx-list-row .dx-mono').last().textContent())?.trim() || '';
    expect(rotatedKeyId).not.toBe('');
    expect(rotatedKeyId).not.toBe(initialKeyId);

    // Reload after rotation -> new rotated key signs challenge and remains AUTHENTICATED
    await page.reload();
    await expect(page.getByText('AUTHENTICATED', { exact: true })).toBeVisible({ timeout: 15_000 });

    // 11. Key Revocation (/app/auth)
    await page.getByRole('button', { name: `Revoke key ${rotatedKeyId}` }).click();
    await page.getByRole('button', { name: 'Confirm Revoke' }).click();
    await expect(page.getByText('UNAUTHENTICATED', { exact: true })).toBeVisible({ timeout: 10_000 });

    expect(pageErrors).toEqual([]);
    expect(corsOrNetworkErrors).toEqual([]);
    expect(unexpected5xx).toEqual([]);
  });
});
