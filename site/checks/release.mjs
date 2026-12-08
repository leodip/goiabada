// Parses DOCS_VERSION and DOCS_LATER_CHANGES for the docs build, and checks
// that every built page carries the exact footer release line and link when a
// version was given, and none when none was.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { fromHtml } from 'hast-util-from-html';

import { builtFiles, textOf, walk } from './privacy.mjs';

const releaseTagBase = 'https://github.com/leodip/goiabada/releases/tag/';

// Matches the Release workflow's and docs publishing script's tag pattern with
// the leading "v" removed (not strict SemVer, so every tag they accept passes).
const versionPattern = /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/;

// Reads DOCS_VERSION and DOCS_LATER_CHANGES from env. An empty value is treated
// as absent. Returns null when no version was given, or { version, laterChanges,
// linkText, linkHref, text }. Throws an error naming the variable and its value
// when either variable is malformed, or when DOCS_LATER_CHANGES is "true" with
// no DOCS_VERSION.
export function parseDocsRelease(env = process.env) {
	const rawVersion = env.DOCS_VERSION ?? '';
	const rawLater = env.DOCS_LATER_CHANGES ?? '';

	if (rawVersion !== '' && !versionPattern.test(rawVersion)) {
		throw new Error(
			`invalid DOCS_VERSION ${JSON.stringify(rawVersion)}: expected <major>.<minor>.<patch>[-prerelease] without a leading v`,
		);
	}
	if (rawLater !== '' && rawLater !== 'true' && rawLater !== 'false') {
		throw new Error(`invalid DOCS_LATER_CHANGES ${JSON.stringify(rawLater)}: expected "true", "false", or empty`);
	}

	const laterChanges = rawLater === 'true';
	if (laterChanges && rawVersion === '') {
		throw new Error('invalid DOCS_LATER_CHANGES "true": cannot be set without DOCS_VERSION');
	}
	if (rawVersion === '') return null;

	const linkText = `Goiabada ${rawVersion}`;
	const linkHref = `${releaseTagBase}v${rawVersion}`;
	const text = laterChanges ? `${linkText} and later changes` : linkText;
	return { version: rawVersion, laterChanges, linkText, linkHref, text };
}

// Throws an error naming every built page under distDir that lacks the exact
// footer release line, link, search exclusion, and placement when release was
// given, or that carries a footer release line when release is null. Stops when
// there is no built page. Returns how many pages it read.
export function assertReleaseOnEveryPage({ distDir, release = null }) {
	const pages = builtFiles(distDir, '.html');
	if (pages.length === 0) throw new Error(`found no built page in ${distDir}: the check reached nothing`);

	const expectedLinkText = release ? `Goiabada ${release.version}` : '';
	const expectedHref = release ? `${releaseTagBase}v${release.version}` : '';
	const expectedText = release ? (release.laterChanges ? `${expectedLinkText} and later changes` : expectedLinkText) : '';

	const findings = [];
	for (const file of pages) {
		const tree = fromHtml(readFileSync(join(distDir, file), 'utf8'));
		const releaseElements = [];
		const privacyNavs = [];
		const footerReleaseLinks = [];
		let order = 0;

		walkWithContext(tree, { parent: null, inNav: false, inMarkdown: false, inHeader: false }, (node, context) => {
			order++;
			const props = node.properties ?? {};
			const classes = props.className ?? [];
			if (node.tagName === 'nav' && props.ariaLabel === 'Privacy') {
				privacyNavs.push({ node, parent: context.parent, order });
			}
			if (classes.includes('site-release')) {
				releaseElements.push({
					node,
					parent: context.parent,
					inNav: context.inNav,
					inMarkdown: context.inMarkdown,
					inHeader: context.inHeader,
					order,
				});
			}
			if (node.tagName === 'a' && !context.inMarkdown && String(props.href ?? '').startsWith(releaseTagBase)) {
				footerReleaseLinks.push({ href: String(props.href) });
			}
		});

		if (release) {
			if (releaseElements.length === 0) {
				findings.push(`  ${file}: no release line "${expectedText}"`);
				continue;
			}
			if (releaseElements.length > 1) {
				findings.push(`  ${file}: expected one release line, found ${releaseElements.length}`);
				continue;
			}
			const match = releaseElements[0];
			if (match.inNav) {
				findings.push(`  ${file}: release line must sit beside the Privacy navigation, not inside it`);
			}
			if (match.inMarkdown) {
				findings.push(`  ${file}: release line must sit in the footer, not in page content`);
			}
			if (!match.inNav && !match.inMarkdown) {
				const parentClasses = match.parent?.properties?.className ?? [];
				const sameRowNav =
					!match.inHeader && parentClasses.includes('site-meta')
						? privacyNavs.find((nav) => nav.parent === match.parent)
						: undefined;
				if (!sameRowNav) {
					findings.push(`  ${file}: release line and Privacy navigation must be direct children of the footer row`);
				} else {
					const rowElements = (match.parent.children ?? []).filter((child) => child.type === 'element');
					if (rowElements[0] !== match.node || match.order > sameRowNav.order) {
						findings.push(`  ${file}: release line must come first in the footer row, before the Privacy navigation`);
					}
				}
			}
			if (match.node.properties?.dataPagefindIgnore === undefined) {
				findings.push(`  ${file}: release line lacks data-pagefind-ignore`);
			}
			const actualText = oneLine(textOf(match.node));
			if (actualText !== expectedText) {
				findings.push(`  ${file}: release line is "${actualText}", want "${expectedText}"`);
			}
			const anchors = [];
			walk(match.node, (node) => {
				if (node.tagName === 'a') anchors.push(node);
			});
			if (anchors.length !== 1) {
				findings.push(`  ${file}: release line must link "${expectedLinkText}" to ${expectedHref}`);
			} else {
				const anchorText = oneLine(textOf(anchors[0]));
				const anchorHref = String(anchors[0].properties?.href ?? '');
				if (anchorText !== expectedLinkText || anchorHref !== expectedHref) {
					findings.push(
						`  ${file}: release link is "${anchorText}" -> "${anchorHref}", want "${expectedLinkText}" -> "${expectedHref}"`,
					);
				}
			}
		} else {
			if (releaseElements.length > 0) {
				for (const match of releaseElements) {
					findings.push(`  ${file}: unexpected release line "${oneLine(textOf(match.node))}" when no version was given`);
				}
			} else if (footerReleaseLinks.length > 0) {
				for (const link of footerReleaseLinks) {
					findings.push(`  ${file}: unexpected release link "${link.href}" when no version was given`);
				}
			}
		}
	}

	if (findings.length > 0) {
		const heading = release
			? `${findings.length} page problem(s): every page must carry the footer release line "${expectedText}":`
			: `${findings.length} page problem(s): no page may carry a footer release line when DOCS_VERSION is not set:`;
		throw new Error(`${heading}\n${findings.join('\n')}`);
	}
	return pages.length;
}

function oneLine(text) {
	return text.replace(/\s+/g, ' ').trim();
}

function walkWithContext(node, context, visit) {
	if (node.type === 'element') {
		visit(node, context);
		const classes = node.properties?.className ?? [];
		const next = {
			parent: node,
			inNav: context.inNav || node.tagName === 'nav',
			inMarkdown: context.inMarkdown || classes.includes('sl-markdown-content'),
			inHeader: context.inHeader || node.tagName === 'header',
		};
		for (const child of node.children ?? []) walkWithContext(child, next, visit);
		if (node.content) walkWithContext(node.content, next, visit);
		return;
	}
	for (const child of node.children ?? []) walkWithContext(child, context, visit);
}
