// The release version parse (DOCS_VERSION and DOCS_LATER_CHANGES) and the check
// that every built page carries the exact footer release line and link when a
// version was given, and none when none was. Expected values and messages are
// literals.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

import buildChecks from './build-checks.mjs';
import { assertReleaseOnEveryPage, parseDocsRelease } from './release.mjs';

const site = 'https://goiabada.dev';

function builtSite(files) {
	const dist = mkdtempSync(join(tmpdir(), 'release-'));
	for (const [path, content] of Object.entries(files)) {
		mkdirSync(dirname(join(dist, path)), { recursive: true });
		writeFileSync(join(dist, path), content);
	}
	return dist;
}

function page(body = '') {
	return `<!doctype html><html><head><meta charset="utf-8"></head><body><main><div class="sl-markdown-content"><h1 id="_top">A page</h1><p>Text.</p></div>${body}</main></body></html>`;
}

function starlightPage(title, body = '') {
	return `<!doctype html><html><head><meta property="og:title" content="${title}"></head><body><main><div class="sl-markdown-content"><h1 id="_top">${title}</h1><p>Text.</p></div>${body}</main></body></html>`;
}

function footerRow(releaseHtml = '') {
	return (
		'<footer class="sl-flex"></footer>' +
		`<div class="site-meta">${releaseHtml}` +
		'<nav class="site-links" aria-label="Privacy">' +
		'<a href="/about/privacy/">Privacy</a>' +
		'<button type="button" class="cookie-settings" data-cc="show-preferencesModal">Cookie settings</button>' +
		'</nav></div>'
	);
}

test('parseDocsRelease treats absent and empty values as no version, and accepts versions in the Release tag shape', () => {
	assert.equal(parseDocsRelease({}), null);
	assert.equal(parseDocsRelease({ DOCS_VERSION: '', DOCS_LATER_CHANGES: '' }), null);
	assert.equal(parseDocsRelease({ DOCS_VERSION: '', DOCS_LATER_CHANGES: 'false' }), null);
	assert.equal(parseDocsRelease({ DOCS_LATER_CHANGES: 'false' }), null);

	assert.deepEqual(parseDocsRelease({ DOCS_VERSION: '1.13.0' }), {
		version: '1.13.0',
		laterChanges: false,
		linkText: 'Goiabada 1.13.0',
		linkHref: 'https://github.com/leodip/goiabada/releases/tag/v1.13.0',
		text: 'Goiabada 1.13.0',
	});
	assert.deepEqual(parseDocsRelease({ DOCS_VERSION: '1.13.0', DOCS_LATER_CHANGES: '' }), {
		version: '1.13.0',
		laterChanges: false,
		linkText: 'Goiabada 1.13.0',
		linkHref: 'https://github.com/leodip/goiabada/releases/tag/v1.13.0',
		text: 'Goiabada 1.13.0',
	});
	assert.deepEqual(parseDocsRelease({ DOCS_VERSION: '1.13.0', DOCS_LATER_CHANGES: 'false' }), {
		version: '1.13.0',
		laterChanges: false,
		linkText: 'Goiabada 1.13.0',
		linkHref: 'https://github.com/leodip/goiabada/releases/tag/v1.13.0',
		text: 'Goiabada 1.13.0',
	});
	assert.deepEqual(parseDocsRelease({ DOCS_VERSION: '1.13.0', DOCS_LATER_CHANGES: 'true' }), {
		version: '1.13.0',
		laterChanges: true,
		linkText: 'Goiabada 1.13.0',
		linkHref: 'https://github.com/leodip/goiabada/releases/tag/v1.13.0',
		text: 'Goiabada 1.13.0 and later changes',
	});

	// Prereleases in the Release workflow's tag shape (not strict SemVer).
	assert.deepEqual(parseDocsRelease({ DOCS_VERSION: '0.0.0-check', DOCS_LATER_CHANGES: 'true' }), {
		version: '0.0.0-check',
		laterChanges: true,
		linkText: 'Goiabada 0.0.0-check',
		linkHref: 'https://github.com/leodip/goiabada/releases/tag/v0.0.0-check',
		text: 'Goiabada 0.0.0-check and later changes',
	});
	assert.deepEqual(parseDocsRelease({ DOCS_VERSION: '1.14.0-rc1' }), {
		version: '1.14.0-rc1',
		laterChanges: false,
		linkText: 'Goiabada 1.14.0-rc1',
		linkHref: 'https://github.com/leodip/goiabada/releases/tag/v1.14.0-rc1',
		text: 'Goiabada 1.14.0-rc1',
	});
	assert.deepEqual(parseDocsRelease({ DOCS_VERSION: '1.14.0-rc..1' }), {
		version: '1.14.0-rc..1',
		laterChanges: false,
		linkText: 'Goiabada 1.14.0-rc..1',
		linkHref: 'https://github.com/leodip/goiabada/releases/tag/v1.14.0-rc..1',
		text: 'Goiabada 1.14.0-rc..1',
	});
	assert.deepEqual(parseDocsRelease({ DOCS_VERSION: '01.02.03-alpha-1.2' }), {
		version: '01.02.03-alpha-1.2',
		laterChanges: false,
		linkText: 'Goiabada 01.02.03-alpha-1.2',
		linkHref: 'https://github.com/leodip/goiabada/releases/tag/v01.02.03-alpha-1.2',
		text: 'Goiabada 01.02.03-alpha-1.2',
	});
});

test('parseDocsRelease refuses malformed DOCS_VERSION values, naming the variable and its value', () => {
	const badVersions = [
		'v1.13.0',
		'1.13',
		'1.13.0.1',
		'1.13.0+build.1',
		'1.13.0-',
		'1.13.0-rc_1',
		' 1.13.0',
		'1.13.0 ',
		' ',
		'1.13.0\n',
		'latest',
	];
	for (const value of badVersions) {
		assert.throws(
			() => parseDocsRelease({ DOCS_VERSION: value }),
			(error) => {
				assert.match(error.message, /DOCS_VERSION/);
				assert.ok(error.message.includes(JSON.stringify(value)), `expected error "${error.message}" to include ${JSON.stringify(value)}`);
				return true;
			},
			`expected DOCS_VERSION=${JSON.stringify(value)} to fail`,
		);
	}
});

test('parseDocsRelease refuses malformed DOCS_LATER_CHANGES values and later changes without a version', () => {
	for (const value of ['yes', '1', '0', 'TRUE', 'False', ' true', 'true ', ' ']) {
		assert.throws(
			() => parseDocsRelease({ DOCS_VERSION: '1.13.0', DOCS_LATER_CHANGES: value }),
			(error) => {
				assert.match(error.message, /DOCS_LATER_CHANGES/);
				assert.ok(error.message.includes(JSON.stringify(value)), `expected error "${error.message}" to include ${JSON.stringify(value)}`);
				return true;
			},
			`expected DOCS_LATER_CHANGES=${JSON.stringify(value)} to fail`,
		);
	}

	assert.throws(
		() => parseDocsRelease({ DOCS_LATER_CHANGES: 'yes' }),
		(error) => {
			assert.match(error.message, /DOCS_LATER_CHANGES/);
			assert.ok(error.message.includes('"yes"'));
			return true;
		},
	);

	for (const env of [{ DOCS_LATER_CHANGES: 'true' }, { DOCS_VERSION: '', DOCS_LATER_CHANGES: 'true' }]) {
		assert.throws(
			() => parseDocsRelease(env),
			(error) => {
				assert.match(error.message, /DOCS_LATER_CHANGES/);
				assert.match(error.message, /DOCS_VERSION/);
				return true;
			},
		);
	}
});

test('pages carrying the exact release line and link pass, counted, for both forms and with no version', (t) => {
	const aloneLine =
		'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a></p>';
	const distAlone = builtSite({
		'index.html': page(footerRow(aloneLine)),
		'404.html': page(footerRow(aloneLine)),
		'guides/a/index.html': page(footerRow(aloneLine)),
	});
	t.after(() => rmSync(distAlone, { recursive: true, force: true }));

	assert.equal(
		assertReleaseOnEveryPage({
			distDir: distAlone,
			release: parseDocsRelease({ DOCS_VERSION: '1.13.0' }),
		}),
		3,
	);

	const laterLine =
		'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a> and later changes</p>';
	const distLater = builtSite({
		'index.html': page(footerRow(laterLine)),
		'404.html': page(footerRow(laterLine)),
		'guides/a/index.html': page(footerRow(laterLine)),
	});
	t.after(() => rmSync(distLater, { recursive: true, force: true }));

	assert.equal(
		assertReleaseOnEveryPage({
			distDir: distLater,
			release: parseDocsRelease({ DOCS_VERSION: '1.13.0', DOCS_LATER_CHANGES: 'true' }),
		}),
		3,
	);

	// No version given: no footer release line; a release-tag link in page prose is not a footer line.
	const distNone = builtSite({
		'index.html': page(footerRow()),
		'404.html': page(footerRow()),
		'guides/a/index.html':
			'<!doctype html><html><head><meta charset="utf-8"></head><body><main>' +
			'<div class="sl-markdown-content"><h1 id="_top">A page</h1>' +
			'<p>See <a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a>.</p></div>' +
			footerRow() +
			'</main></body></html>',
	});
	t.after(() => rmSync(distNone, { recursive: true, force: true }));

	assert.equal(assertReleaseOnEveryPage({ distDir: distNone, release: null }), 3);
});

test('when a version is given alone, pages lacking the exact line, link, search exclusion or placement fail, naming each page', (t) => {
	const good =
		'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a></p>';
	const dist = builtSite({
		'index.html': page(footerRow(good)),
		// 404 rendered without the release line.
		'404.html': page(footerRow()),
		// Unexpected "and later changes" suffix.
		'guides/wrong-text/index.html': page(
			footerRow(
				'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a> and later changes</p>',
			),
		),
		// Wrong link href (missing v).
		'guides/wrong-href/index.html': page(
			footerRow(
				'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/1.13.0">Goiabada 1.13.0</a></p>',
			),
		),
		// Plain text with no link.
		'guides/no-link/index.html': page(footerRow('<p class="site-release" data-pagefind-ignore>Goiabada 1.13.0</p>')),
		// Missing data-pagefind-ignore.
		'guides/indexed/index.html': page(
			footerRow('<p class="site-release"><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a></p>'),
		),
		// Placed inside the Privacy nav instead of beside it.
		'guides/in-nav/index.html': page(
			'<footer class="sl-flex"></footer><div class="site-meta"><nav class="site-links" aria-label="Privacy">' +
				good +
				'<a href="/about/privacy/">Privacy</a></nav></div>',
		),
		// Placed after the Privacy nav instead of first in the row.
		'guides/after-nav/index.html': page(
			'<footer class="sl-flex"></footer><div class="site-meta"><nav class="site-links" aria-label="Privacy">' +
				'<a href="/about/privacy/">Privacy</a></nav>' +
				good +
				'</div>',
		),
		// Placed in the page header instead of beside the Privacy nav in the footer row.
		'guides/in-header/index.html':
			`<!doctype html><html><head><meta charset="utf-8"></head><body><header>${good}</header><main>` +
			'<div class="sl-markdown-content"><h1 id="_top">A page</h1><p>Text.</p></div>' +
			footerRow() +
			'</main></body></html>',
		// Wrapped in a separate parent instead of being a direct child of the footer row.
		'guides/separate-parent/index.html': page(
			'<footer class="sl-flex"></footer><div class="site-meta"><div>' +
				good +
				'</div><nav class="site-links" aria-label="Privacy">' +
				'<a href="/about/privacy/">Privacy</a></nav></div>',
		),
		// Duplicate release line.
		'guides/duplicate/index.html': page(footerRow(good + good)),
	});
	t.after(() => rmSync(dist, { recursive: true, force: true }));

	assert.throws(
		() =>
			assertReleaseOnEveryPage({
				distDir: dist,
				release: parseDocsRelease({ DOCS_VERSION: '1.13.0' }),
			}),
		(error) => {
			for (const file of [
				'404.html',
				'guides/wrong-text/index.html',
				'guides/wrong-href/index.html',
				'guides/no-link/index.html',
				'guides/indexed/index.html',
				'guides/in-nav/index.html',
				'guides/after-nav/index.html',
				'guides/in-header/index.html',
				'guides/separate-parent/index.html',
				'guides/duplicate/index.html',
			]) {
				assert.ok(error.message.includes(`  ${file}:`), `expected error to name ${file}:\n${error.message}`);
			}
			assert.ok(!error.message.includes('  index.html:'), `valid index.html should not be reported:\n${error.message}`);
			return true;
		},
	);
});

test('when later changes are set, pages missing "and later changes" or linking the whole sentence fail, naming each page', (t) => {
	const good =
		'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a> and later changes</p>';
	const dist = builtSite({
		'index.html': page(footerRow(good)),
		// Missing "and later changes".
		'guides/missing-later/index.html': page(
			footerRow(
				'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a></p>',
			),
		),
		// Link wraps the whole sentence instead of only "Goiabada 1.13.0".
		'guides/whole-link/index.html': page(
			footerRow(
				'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0 and later changes</a></p>',
			),
		),
	});
	t.after(() => rmSync(dist, { recursive: true, force: true }));

	assert.throws(
		() =>
			assertReleaseOnEveryPage({
				distDir: dist,
				release: parseDocsRelease({ DOCS_VERSION: '1.13.0', DOCS_LATER_CHANGES: 'true' }),
			}),
		(error) => {
			assert.ok(error.message.includes('  guides/missing-later/index.html:'), error.message);
			assert.ok(error.message.includes('  guides/whole-link/index.html:'), error.message);
			assert.ok(!error.message.includes('  index.html:'), error.message);
			return true;
		},
	);
});

test('when no version is given, a page carrying a release line or footer release link fails the build, naming the page', (t) => {
	const dist = builtSite({
		'index.html': page(footerRow()),
		'guides/with-line/index.html': page(
			footerRow(
				'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a></p>',
			),
		),
		'guides/plain-line/index.html': page(footerRow('<p class="site-release">Goiabada 1.13.0</p>')),
		'guides/unclassed-link/index.html': page(
			footerRow('<p><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a></p>'),
		),
	});
	t.after(() => rmSync(dist, { recursive: true, force: true }));

	assert.throws(() => assertReleaseOnEveryPage({ distDir: dist, release: null }), (error) => {
		for (const file of ['guides/with-line/index.html', 'guides/plain-line/index.html', 'guides/unclassed-link/index.html']) {
			assert.ok(error.message.includes(`  ${file}:`), `expected error to name ${file}:\n${error.message}`);
		}
		assert.ok(!error.message.includes('  index.html:'), error.message);
		return true;
	});
});

test('a build with no page stops the release check rather than pass', (t) => {
	const dist = builtSite({ 'robots.txt': 'User-agent: *\n' });
	t.after(() => rmSync(dist, { recursive: true, force: true }));

	assert.throws(() => assertReleaseOnEveryPage({ distDir: dist, release: null }), {
		message: /found no built page in .*: the check reached nothing/,
	});
	assert.throws(
		() => assertReleaseOnEveryPage({ distDir: dist, release: parseDocsRelease({ DOCS_VERSION: '1.13.0' }) }),
		{ message: /found no built page in .*: the check reached nothing/ },
	);
});

async function runBuildDone(files, options = {}) {
	const root = mkdtempSync(join(tmpdir(), 'release-build-'));
	for (const [path, content] of Object.entries({ 'src/a.go': '"https://goiabada.dev/"\n', ...files })) {
		mkdirSync(dirname(join(root, path)), { recursive: true });
		writeFileSync(join(root, path), content);
	}
	const integration = buildChecks({ srcDir: join(root, 'src'), llms: { title: 'Goiabada', summary: 'x' }, ...options });
	try {
		await integration.hooks['astro:config:done']({ config: { site } });
		await integration.hooks['astro:build:done']({ dir: pathToFileURL(join(root, 'dist') + '/'), logger: { info() {} } });
		return undefined;
	} catch (error) {
		return error;
	} finally {
		rmSync(root, { recursive: true, force: true });
	}
}

test('buildChecks fails when a version was given and a page lacks it, and when none was given and a page carries one', async () => {
	const release = parseDocsRelease({ DOCS_VERSION: '1.13.0', DOCS_LATER_CHANGES: 'true' });
	const line =
		'<p class="site-release" data-pagefind-ignore><a href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Goiabada 1.13.0</a> and later changes</p>';

	const missing = await runBuildDone(
		{
			'dist/index.html': starlightPage('Home', footerRow(line)),
			'dist/guides/a/index.html': starlightPage('A guide', footerRow()),
		},
		{ release },
	);
	assert.match(missing?.message ?? '', /guides\/a\/index\.html:/);

	assert.equal(
		await runBuildDone(
			{
				'dist/index.html': starlightPage('Home', footerRow(line)),
				'dist/guides/a/index.html': starlightPage('A guide', footerRow(line)),
			},
			{ release },
		),
		undefined,
	);

	const unexpected = await runBuildDone(
		{
			'dist/index.html': starlightPage('Home', footerRow()),
			'dist/guides/a/index.html': starlightPage('A guide', footerRow(line)),
		},
		{ release: null },
	);
	assert.match(unexpected?.message ?? '', /guides\/a\/index\.html:/);
});
