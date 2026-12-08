// The docs site in a real browser, against a running docs image (checks/docs-browser.sh): its pages
// work under their Content-Security-Policy, the consent prompt holds Google Analytics back until
// the visitor accepts, and the footer shows the release line the image was built with (or none)
// while search leaves it out. Every test fails on a policy violation (fixtures.mjs).
import { expect, googleHitUrl, googleTagUrl, isGoogle, settle, test } from './fixtures.mjs';

// Pages that between them hold what the policy must let run: Starlight's own scripts, Expressive
// Code's colours and copy buttons, tabs, the generated API reference, the image zoom, and the
// consent prompt on each. Each is searched and switched to both themes.
const pages = [
	{
		name: 'the home page',
		path: '/',
		async exercise(page) {
			const zoomed = page.locator('dialog.image-zoom');
			await page.getByRole('button', { name: /^Enlarge: The sign-in page/ }).click();
			await expect(zoomed).toBeVisible();
			await expect.poll(() => zoomed.locator('img').evaluate((image) => image.complete && image.naturalWidth)).toBeGreaterThan(0);
			await page.keyboard.press('Escape');
			await expect(zoomed).toBeHidden();
		},
	},
	{
		name: 'a page with code blocks and tabs',
		path: '/deploy/database/',
		async exercise(page) {
			const tabs = page.locator('starlight-tabs').first().getByRole('tab');
			const second = tabs.nth(1);
			await second.click();
			await expect(second).toHaveAttribute('aria-selected', 'true');
			await expect(page.locator('.expressive-code').first()).toBeVisible();
		},
	},
	{
		name: 'an Admin API operation page',
		path: '/reference/api/admin/operations/getuser/',
		async exercise(page) {
			await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
		},
	},
	{
		name: 'the Privacy page',
		path: '/about/privacy/',
		async exercise(page) {
			await expect(page.getByRole('heading', { level: 1, name: 'Privacy' })).toBeVisible();
		},
	},
];

for (const { name, path, exercise } of pages) {
	test(`${name} works under its Content-Security-Policy`, async ({ page }) => {
		const response = await page.goto(path);
		expect(response.status(), `${path} is a built page`).toBe(200);
		await expect(page.locator('head > meta[http-equiv="Content-Security-Policy"]')).toHaveCount(1);
		await expect(consentPrompt(page)).toBeVisible();

		await exercise(page);

		// Pagefind's search, which runs WebAssembly.
		await page.getByRole('button', { name: 'Search' }).click();
		const search = page.locator('#starlight__search');
		await search.locator('input').fill('database');
		await expect(search.locator('.pagefind-ui__result').first()).toBeVisible();
		await page.keyboard.press('Escape');

		const theme = page.getByRole('combobox', { name: 'Select theme' });
		for (const choice of ['light', 'dark']) {
			await theme.selectOption(choice);
			await expect(page.locator('html')).toHaveAttribute('data-theme', choice);
		}
	});
}

test('the policy refuses an inline script the build did not produce', async ({ page, cspViolations }) => {
	await page.goto('/');
	await page.evaluate(() => {
		const script = document.createElement('script');
		script.textContent = 'window.injected = true';
		document.head.append(script);
	});
	await settle([page]);
	expect(await page.evaluate(() => window.injected)).toBeUndefined();
	expect(cspViolations).toEqual([expect.stringMatching(/: script-src-elem blocked inline/)]);
	// The refusal this test caused, so the watcher's end-of-test check passes.
	cspViolations.length = 0;
});

test('nothing reaches Google before Accept, its tag loads after Accept, and nothing after withdrawal', async ({
	page,
	context,
	offSite,
}) => {
	await page.goto('/');
	await expect(consentPrompt(page)).toBeVisible();
	await page.waitForLoadState('networkidle');
	expect(offSite, 'requests to other sites before any choice').toEqual([]);
	expect(await context.cookies(), 'cookies before any choice').toEqual([]);

	let tag = page.waitForRequest(googleTagUrl);
	await consentPrompt(page).getByRole('button', { name: 'Accept' }).click();
	await tag;
	await expect.poll(() => offSite.some((url) => googleHitUrl.test(url)), 'a hit after Accept').toBe(true);
	await expect.poll(() => cookieNames(context)).toEqual(['_ga', '_ga_CYZXDTHNB1']);
	await expect(consentPrompt(page)).toBeHidden();

	// The choice stands on the next page, with no prompt.
	tag = page.waitForRequest(googleTagUrl);
	await page.goto('/deploy/database/');
	await tag;
	await expect(consentPrompt(page)).toBeHidden();
	expect(offSite.filter((url) => !isGoogle(url)), 'requests to other sites than Google').toEqual([]);

	// Withdrawing from Cookie settings deletes Analytics' cookies and reloads the page.
	await cookieSettings(page).click();
	const settings = page.getByRole('dialog', { name: 'Cookie settings' });
	await expect(settings).toBeVisible();
	const reloaded = page.waitForEvent('load');
	offSite.length = 0;
	await settings.getByRole('button', { name: 'Reject' }).click();
	await reloaded;
	await page.waitForLoadState('networkidle');
	expect(offSite, 'requests to other sites after withdrawal').toEqual([]);
	expect(await cookieNames(context), 'cookies after withdrawal').toEqual([]);

	await page.goto('/about/privacy/');
	await page.waitForLoadState('networkidle');
	await expect(consentPrompt(page)).toBeHidden();
	expect(offSite, 'requests to other sites on the next page').toEqual([]);
});

test('Reject sends nothing to Google, on this page or the next', async ({ page, context, offSite }) => {
	await page.goto('/');
	await expect(consentPrompt(page)).toBeVisible();
	await consentPrompt(page).getByRole('button', { name: 'Reject' }).click();
	await expect(consentPrompt(page)).toBeHidden();
	await page.goto('/deploy/database/');
	await page.waitForLoadState('networkidle');
	await expect(consentPrompt(page)).toBeHidden();
	expect(offSite).toEqual([]);
	expect(await context.cookies()).toEqual([]);
});

test('a browser sending Global Privacy Control gets no prompt and nothing from Google', async ({
	page,
	context,
	offSite,
}) => {
	await context.addInitScript(() => {
		Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', { get: () => true });
	});
	await page.goto('/');
	await page.waitForLoadState('networkidle');
	await expect(consentPrompt(page)).toBeHidden();
	expect(offSite).toEqual([]);
	expect(await context.cookies()).toEqual([]);

	// Cookie settings still opens, so the visitor can opt in.
	await cookieSettings(page).click();
	await expect(page.getByRole('dialog', { name: 'Cookie settings' })).toBeVisible();
});

// Reads DOCS_VERSION and DOCS_LATER_CHANGES independently of the site's build checks so a wrong
// wording or link format in the build still fails here. Empty means absent.
function expectedFooterRelease(env = process.env) {
	const version = env.DOCS_VERSION ?? '';
	const later = env.DOCS_LATER_CHANGES ?? '';
	if (later !== '' && later !== 'true' && later !== 'false') {
		throw new Error(`invalid DOCS_LATER_CHANGES ${JSON.stringify(later)}: expected "true", "false", or empty`);
	}
	if (later === 'true' && version === '') {
		throw new Error('invalid DOCS_LATER_CHANGES "true": cannot be set without DOCS_VERSION');
	}
	if (version === '') return null;
	const linkText = `Goiabada ${version}`;
	return {
		version,
		linkText,
		linkHref: `https://github.com/leodip/goiabada/releases/tag/v${version}`,
		text: later === 'true' ? `${linkText} and later changes` : linkText,
	};
}

test('the home page footer shows the release line beside Privacy and search leaves it out', async ({ page }) => {
	const expected = expectedFooterRelease();

	if (!expected) {
		await page.goto('/');
		await expect(page.getByRole('navigation', { name: 'Privacy' })).toBeVisible();
		await expect(page.locator('.site-release')).toHaveCount(0);
		await expect(page.locator('.site-meta a[href^="https://github.com/leodip/goiabada/releases/tag/"]')).toHaveCount(0);
		return;
	}

	for (const { width, height, sideBySide } of [
		{ width: 1280, height: 900, sideBySide: true },
		{ width: 375, height: 667, sideBySide: false },
	]) {
		await page.setViewportSize({ width, height });
		await page.goto('/');

		const privacy = page.getByRole('navigation', { name: 'Privacy' });
		const release = page.locator('.site-release');
		await expect(privacy).toBeVisible();
		await expect(release).toHaveCount(1);
		await expect(release).toBeVisible();
		await expect(release).toHaveText(expected.text);

		const link = release.getByRole('link', { name: expected.linkText, exact: true });
		await expect(link).toHaveCount(1);
		await expect(link).toBeVisible();
		await expect(link).toHaveAttribute('href', expected.linkHref);

		// Beside the Privacy navigation, not inside it, and before it in the same row.
		await expect(privacy.locator('.site-release')).toHaveCount(0);
		await expect(privacy.getByRole('link', { name: expected.linkText })).toHaveCount(0);

		const layout = await page.evaluate(() => {
			const rel = document.querySelector('.site-release');
			const nav = document.querySelector('nav[aria-label="Privacy"]');
			const rect = (el) => {
				const { x, y, width, height } = el.getBoundingClientRect();
				return { x, y, width, height };
			};
			return {
				sameParent: rel.parentElement === nav.parentElement,
				contains: nav.contains(rel),
				beforeNav: Boolean(rel.compareDocumentPosition(nav) & Node.DOCUMENT_POSITION_FOLLOWING),
				release: rect(rel),
				privacy: rect(nav),
				scrollWidth: document.documentElement.scrollWidth,
			};
		});

		expect(layout.sameParent, `release line and Privacy navigation share a row at ${width}px`).toBe(true);
		expect(layout.contains, `release line is outside Privacy navigation at ${width}px`).toBe(false);
		expect(layout.beforeNav, `release line comes before Privacy navigation at ${width}px`).toBe(true);
		expect(layout.scrollWidth, `no horizontal overflow at ${width}px`).toBeLessThanOrEqual(width);

		for (const [label, box] of [
			['release line', layout.release],
			['Privacy navigation', layout.privacy],
		]) {
			expect(box.width, `${label} has width at ${width}px`).toBeGreaterThan(0);
			expect(box.height, `${label} has height at ${width}px`).toBeGreaterThan(0);
			expect(box.x, `${label} stays within left edge at ${width}px`).toBeGreaterThanOrEqual(0);
			expect(box.x + box.width, `${label} stays within right edge at ${width}px`).toBeLessThanOrEqual(width);
		}

		const onOneRow =
			Math.abs(layout.release.y - layout.privacy.y) < 5 &&
			layout.release.x + layout.release.width <= layout.privacy.x + 1;
		const wrappedCleanly = layout.release.y + layout.release.height <= layout.privacy.y + 1;

		if (sideBySide && expected.text.length <= 50) {
			expect(Math.abs(layout.release.y - layout.privacy.y), `release line and Privacy on one row at ${width}px`).toBeLessThan(5);
			expect(layout.release.x + layout.release.width, `release line to the left of Privacy at ${width}px`).toBeLessThanOrEqual(
				layout.privacy.x + 1,
			);
		} else {
			// When the row wraps (on a phone or with an unusually long prerelease version), it wraps cleanly without overlap.
			expect(onOneRow || wrappedCleanly, `release line and Privacy do not overlap at ${width}px`).toBe(true);
		}

		if (!sideBySide) {
			// A long unbroken prerelease version token must shrink and wrap inside the phone viewport.
			const longVersion = '1.14.0-rc.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
			const longLayout = await page.evaluate((longText) => {
				const rel = document.querySelector('.site-release');
				const anchor = rel.querySelector('a');
				const nav = document.querySelector('nav[aria-label="Privacy"]');
				const rect = (el) => {
					const { x, y, width, height } = el.getBoundingClientRect();
					return { x, y, width, height };
				};
				const original = anchor.textContent;
				anchor.textContent = longText;
				const measured = {
					release: rect(rel),
					link: rect(anchor),
					privacy: rect(nav),
					scrollWidth: document.documentElement.scrollWidth,
				};
				anchor.textContent = original;
				return measured;
			}, `Goiabada ${longVersion}`);

			expect(longLayout.scrollWidth, `no horizontal overflow with a long version at ${width}px`).toBeLessThanOrEqual(width);
			for (const [label, box] of [
				['long release line', longLayout.release],
				['long release link', longLayout.link],
				['Privacy navigation with long release', longLayout.privacy],
			]) {
				expect(box.x, `${label} stays within left edge at ${width}px`).toBeGreaterThanOrEqual(0);
				expect(box.x + box.width, `${label} stays within right edge at ${width}px`).toBeLessThanOrEqual(width);
			}
			expect(
				longLayout.release.y + longLayout.release.height,
				`wrapped long release line sits above Privacy at ${width}px`,
			).toBeLessThanOrEqual(longLayout.privacy.y + 1);
		}
	}

	// Search must leave the footer's release line out (data-pagefind-ignore). Quoted as an exact
	// phrase because Pagefind splits hyphens and strips dots, so unquoted "0.0.0-check" would match
	// pages containing both "000" (such as 0.0.0.0 or 1,000) and the word "check".
	const versionQuery = `"${expected.version}"`;
	await page.setViewportSize({ width: 1280, height: 900 });
	await page.getByRole('button', { name: 'Search' }).click();
	const search = page.locator('#starlight__search');
	await search.locator('input').fill(versionQuery);
	await expect(search.locator('.pagefind-ui__message')).toHaveText(`No results for ${versionQuery}`);
	await expect(search.locator('.pagefind-ui__result')).toHaveCount(0);
	await page.keyboard.press('Escape');
});

for (const { width, height } of [
	{ width: 1280, height: 900 },
	{ width: 375, height: 667 },
]) {
	test(`Accept and Reject sit side by side, alike, ${width} pixels wide`, async ({ page }) => {
		await page.setViewportSize({ width, height });
		await page.goto('/');
		const prompt = consentPrompt(page);
		await expect(prompt).toBeVisible();
		// Measured once the prompt has finished sliding in, both at the same moment.
		await page.evaluate(() => Promise.all(document.getAnimations().map((animation) => animation.finished)));
		const boxes = await page.evaluate(() =>
			['Accept', 'Reject'].map((name) => {
				const button = [...document.querySelectorAll('#cc-main .cm button')].find((b) => b.textContent.trim() === name);
				const { x, y, width, height } = button.getBoundingClientRect();
				return { x, y, width, height };
			}),
		);
		const [accept, reject] = boxes;
		await expect(prompt.getByRole('button', { name: 'Accept' })).toBeVisible();
		await expect(prompt.getByRole('button', { name: 'Reject' })).toBeVisible();

		expect(Math.abs(accept.y - reject.y), 'Accept and Reject on one line').toBeLessThan(1);
		const [left, right] = accept.x < reject.x ? [accept, reject] : [reject, accept];
		expect(left.x + left.width, 'Accept and Reject apart').toBeLessThanOrEqual(right.x);
		expect(Math.abs(accept.width - reject.width), 'Accept and Reject the same width').toBeLessThan(1);
		expect(accept.height).toBe(reject.height);
		for (const box of [accept, reject]) {
			expect(box.x).toBeGreaterThanOrEqual(0);
			expect(box.x + box.width).toBeLessThanOrEqual(width);
		}
	});
}

// WCAG 2.2's 1.4.3: text at least 4.5:1 against its background, which the prompt's and Cookie
// settings' buttons meet in both themes, as they are and under the pointer.
for (const theme of ['light', 'dark']) {
	test(`the consent buttons' text has at least 4.5:1 contrast in the ${theme} theme`, async ({ page }) => {
		await page.goto('/');
		await page.getByRole('combobox', { name: 'Select theme' }).selectOption(theme);
		await expect(page.locator('html')).toHaveAttribute('data-theme', theme);

		const prompt = consentPrompt(page);
		await expect(prompt).toBeVisible();
		for (const name of ['Accept', 'Reject']) await expectContrast(page, prompt.getByRole('button', { name }), `prompt's ${name}`);

		await cookieSettings(page).click();
		const settings = page.getByRole('dialog', { name: 'Cookie settings' });
		await expect(settings).toBeVisible();
		for (const name of ['Accept', 'Reject', 'Save']) {
			await expectContrast(page, settings.getByRole('button', { name, exact: true }), `Cookie settings' ${name}`);
		}
	});
}

async function expectContrast(page, button, what) {
	// Its colours change at once under the pointer, not through a transition half-way.
	await button.evaluate((element) => {
		element.style.transition = 'none';
	});
	await page.mouse.move(0, 0);
	expect(contrast(await colours(button)), `${what}'s contrast`).toBeGreaterThanOrEqual(4.5);
	await button.hover();
	expect(contrast(await colours(button)), `${what}'s contrast under the pointer`).toBeGreaterThanOrEqual(4.5);
}

// The button's text colour and the first opaque background behind it, as [r, g, b] each.
function colours(button) {
	return button.evaluate((element) => {
		const rgb = (value) => {
			const [r, g, b, a = 1] = value.match(/[\d.]+/g).map(Number);
			return { rgb: [r, g, b], a };
		};
		let node = element;
		let background = rgb(getComputedStyle(node).backgroundColor);
		while (background.a === 0 && node.parentElement) {
			node = node.parentElement;
			background = rgb(getComputedStyle(node).backgroundColor);
		}
		if (background.a !== 1) throw new Error(`a translucent background behind the button: ${getComputedStyle(node).backgroundColor}`);
		return { text: rgb(getComputedStyle(element).color).rgb, background: background.rgb };
	});
}

// WCAG's contrast ratio of two sRGB colours, from their relative luminance.
function contrast({ text, background }) {
	const luminance = (rgb) => {
		const [r, g, b] = rgb.map((channel) => {
			const c = channel / 255;
			return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
		});
		return 0.2126 * r + 0.7152 * g + 0.0722 * b;
	};
	const [lighter, darker] = [luminance(text), luminance(background)].sort((a, b) => b - a);
	return (lighter + 0.05) / (darker + 0.05);
}

// A region rather than a dialog: the prompt doesn't stop the visitor reading.
function consentPrompt(page) {
	return page.getByRole('region', { name: 'Can we count your visit?' });
}

function cookieSettings(page) {
	return page.getByRole('navigation', { name: 'Privacy' }).getByRole('button', { name: 'Cookie settings' });
}

async function cookieNames(context) {
	return (await context.cookies()).map((cookie) => cookie.name).sort();
}
