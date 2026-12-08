// The llms files: /llms.txt, the llmstxt.org index of every page with its title,
// URL and description, and /llms-full.txt, every page's content as Markdown, each
// headed by its title and URL. Both are written from the pages the build
// published, so the generated API reference is in them like any other page, and
// when the build was given a release version both state it once in their head
// (after title and summary in llms.txt, as the first line in llms-full.txt). The
// sync check reads them back and fails the build when either file's head
// disagrees with the build's release version or when the entries and the pages
// disagree: a page missing from either file, an entry naming no page, or an
// entry missing text its page renders. The 404 page documents nothing and is in
// neither.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

import { fromHtml } from 'hast-util-from-html';
import { select, selectAll } from 'hast-util-select';
import { defaultHandlers, toMdast } from 'hast-util-to-mdast';
import { fromMarkdown } from 'mdast-util-from-markdown';
import { gfmStrikethroughToMarkdown } from 'mdast-util-gfm-strikethrough';
import { gfmTableToMarkdown } from 'mdast-util-gfm-table';
import { gfmTaskListItemToMarkdown } from 'mdast-util-gfm-task-list-item';
import { toMarkdown } from 'mdast-util-to-markdown';
import { toString } from 'mdast-util-to-string';

// The two files' names, at the site's root. A page may link to them, and
// astro.config.mjs keeps those two links from the link check, which runs before
// they are written.
export const indexFile = 'llms.txt';
export const fullFile = 'llms-full.txt';

// GitHub's tables, strikethrough and task lists, which the converter emits, but
// not its autolink literals: those escape the colon of every URL in prose.
const markdownOptions = {
	bullet: '-',
	listItemIndent: 'one',
	fences: true,
	extensions: [gfmTableToMarkdown({ tablePipeAlign: false }), gfmStrikethroughToMarkdown(), gfmTaskListItemToMarkdown()],
};

// The text of a parsed entry, as a reader sees it: link and image targets and
// raw HTML are not text.
const textOptions = { includeImageAlt: false, includeHtml: false };

// Elements that sit inside a line of text. Any other element starts and ends a
// block, and the text of each block is one piece the sync check looks for.
const inlineElements = new Set([
	'a', 'abbr', 'b', 'bdi', 'bdo', 'br', 'cite', 'code', 'data', 'del', 'dfn', 'em', 'i', 'img', 'ins',
	'kbd', 'mark', 'q', 's', 'samp', 'small', 'span', 'strong', 'sub', 'sup', 'time', 'u', 'var', 'wbr',
]);

// Elements that render no text a reader needs: scripts, icons and controls.
const droppedElements = new Set(['script', 'style', 'svg', 'template', 'button']);

// Every page the build published under distDir, ordered by URL, as
// { url, title, description, content, tree }. content is the page's main
// content as hast, without what Starlight and Footer.astro render around it
// (the page footer and the site-meta row holding the release line, Privacy and
// Cookie settings) or for screen readers and controls only, and without the
// title heading, which heads the page's entry instead. description is the page's
// description meta tag, or, on a page with none, as on every page of the
// generated API reference, the first sentence of the first paragraph it renders;
// it is empty on a page with neither, which the sync check refuses.
function readPages(distDir, site) {
	const pages = [];
	for (const file of htmlFiles(distDir)) {
		const path = relative(distDir, file).split(sep).join('/');
		if (path === '404.html') continue;
		const url = new URL(`/${path.replace(/(^|\/)index\.html$/, '$1')}`, site).href;
		const tree = fromHtml(readFileSync(file, 'utf8'));
		const title = metaContent(tree, 'meta[property="og:title"]') ?? oneLine(textOf(select('h1#_top', tree)));
		const main = select('main', tree) ?? select('body', tree) ?? tree;
		const content = { type: 'root', children: prune(main.children, title, false) };
		const description = metaContent(tree, 'meta[name="description"]') || firstSentence(oneLine(textOf(select('p', content))));
		pages.push({ url, title, description, content, tree });
	}
	return pages.sort((a, b) => (a.url < b.url ? -1 : a.url > b.url ? 1 : 0));
}

function* htmlFiles(dir) {
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const path = join(dir, entry.name);
		if (entry.isDirectory()) yield* htmlFiles(path);
		else if (entry.isFile() && entry.name.endsWith('.html')) yield path;
	}
}

function prune(nodes, title, inMarkdown) {
	const kept = [];
	for (const node of nodes) {
		if (node.type === 'text') {
			kept.push(node);
			continue;
		}
		if (node.type !== 'element') continue;
		const classes = node.properties.className ?? [];
		if (droppedElements.has(node.tagName)) continue;
		if (node.properties.dataPagefindIgnore !== undefined) continue;
		if (classes.includes('sr-only') || classes.includes('sl-anchor-link')) continue;
		if (!inMarkdown && (node.tagName === 'footer' || classes.includes('site-meta'))) continue;
		if (node.tagName === 'h1' && node.properties.id === '_top' && oneLine(textOf(node)) === title) continue;
		const markdown = inMarkdown || classes.includes('sl-markdown-content');
		kept.push({ ...node, children: prune(node.children, title, markdown) });
	}
	return kept;
}

function metaContent(tree, selector) {
	const content = select(selector, tree)?.properties.content;
	return content === undefined ? undefined : oneLine(String(content));
}

function textOf(node) {
	if (!node) return '';
	if (node.type === 'text') return node.value;
	return (node.children ?? []).map(textOf).join('');
}

function oneLine(text) {
	return text.replace(/\s+/g, ' ').trim();
}

// A text up to the first full stop, question or exclamation mark that ends a
// word, or the whole text when none does.
function firstSentence(text) {
	return /^.*?[.!?](?=\s|$)/.exec(text)?.[0] ?? text;
}

// The letters and digits of a text, which is what the sync check compares:
// Markdown adds and escapes punctuation, and moves whitespace, but keeps these.
function squash(text) {
	return text.normalize('NFC').replace(/[^\p{L}\p{N}]+/gu, '');
}

// The pages in the order the files list them: the sidebar's groups in its order,
// a nested group's pages within its top-level group, then every page the sidebar
// does not list, by URL. Returns [{ label, pages }].
function sections(pages, site) {
	const byUrl = new Map(pages.map((page) => [page.url, page]));
	const placed = new Set();
	const result = [];
	const sidebar = pages.map((page) => select('#starlight__sidebar .top-level', page.tree)).find(Boolean);
	for (const item of sidebar?.children ?? []) {
		const group = item.type === 'element' ? select('details', item) : undefined;
		if (!group) continue;
		const grouped = [];
		for (const link of selectAll('a[href]', group)) {
			const page = byUrl.get(new URL(String(link.properties.href), site).href);
			if (page && !placed.has(page.url)) {
				placed.add(page.url);
				grouped.push(page);
			}
		}
		if (grouped.length > 0) result.push({ label: oneLine(textOf(select('summary', group))), pages: grouped });
	}
	const rest = pages.filter((page) => !placed.has(page.url));
	if (rest.length > 0) result.push({ label: 'Other pages', pages: rest });
	return result;
}

// The release sentence carried by llms.txt and llms-full.txt when the build was
// given a version, or null when none was.
function releaseSentence(release) {
	if (!release) return null;
	return release.laterChanges
		? `These docs describe Goiabada ${release.version} and later changes.`
		: `These docs describe Goiabada ${release.version}.`;
}

// Writes llms.txt and llms-full.txt into distDir, from the pages there, and
// returns how many pages they hold. title and summary head llms.txt; when
// release is given, both files carry the release sentence in their head.
export function writeLlmsFiles({ distDir, site, title, summary, release = null }) {
	const ordered = sections(readPages(distDir, site), site);
	const fullUrl = new URL(`/${fullFile}`, site).href;
	const sentence = releaseSentence(release);

	const index = [
		{ type: 'heading', depth: 1, children: [text(title)] },
		{ type: 'blockquote', children: [paragraph([text(summary)])] },
		...(sentence ? [paragraph([text(sentence)])] : []),
		paragraph([text('Every page below, in full and as Markdown, is in one file: '), link(fullUrl, fullFile)]),
	];
	for (const section of ordered) {
		index.push({ type: 'heading', depth: 2, children: [text(section.label)] });
		index.push({
			type: 'list',
			spread: false,
			children: section.pages.map((page) => ({
				type: 'listItem',
				spread: false,
				children: [
					paragraph([link(page.url, page.title), ...(page.description ? [text(`: ${page.description}`)] : [])]),
				],
			})),
		});
	}
	writeFileSync(join(distDir, indexFile), toMarkdown({ type: 'root', children: index }, markdownOptions));

	const entries = ordered.flatMap((section) => section.pages).map((page) => {
		const body = toMdast({ type: 'root', children: transform(page.content.children, page.url) }, { handlers: { ul: schemaList } });
		const entry = [
			{ type: 'heading', depth: 1, children: [text(page.title)] },
			paragraph([text(`Source: ${page.url}`)]),
			...body.children,
		];
		return toMarkdown({ type: 'root', children: entry }, markdownOptions);
	});
	const fullParts = sentence ? [`${sentence}\n`, ...entries] : entries;
	writeFileSync(join(distDir, fullFile), fullParts.join('\n'));

	return entries.length;
}

function text(value) {
	return { type: 'text', value };
}

function paragraph(children) {
	return { type: 'paragraph', children };
}

function link(url, label) {
	return { type: 'link', url, children: [text(label)] };
}

function element(tagName, properties, children) {
	return { type: 'element', tagName, properties, children };
}

// Rewrites what Starlight renders from its components into the plain HTML a
// Markdown converter knows: a code frame into a fenced block, tabs into each
// panel under its label, an aside into a block quote under its title, a card
// into its body under its title, a link card into a link and its description,
// a hero's buttons into a list of links, and an API operation as openAPIElement
// lays it out. Links and images become absolute, since the file is read away
// from the site.
function transform(nodes, pageUrl) {
	return nodes.flatMap((node) => {
		if (node.type !== 'element') return [node];
		const classes = node.properties.className ?? [];
		const openAPI = openAPIElement(node, pageUrl);
		if (openAPI) return openAPI;
		if (classes.includes('expressive-code')) return codeFrame(node);
		if (node.tagName === 'starlight-tabs') return tabs(node, pageUrl);
		if (classes.includes('starlight-aside')) {
			const heading = select('.starlight-aside__title', node);
			const body = select('.starlight-aside__content', node);
			return [
				element('blockquote', {}, [
					element('p', {}, [element('strong', {}, [text(oneLine(textOf(heading)))])]),
					...transform(body?.children ?? [], pageUrl),
				]),
			];
		}
		if (node.tagName === 'article' && classes.includes('card')) {
			const title = select('.title', node);
			const body = select('.body', node);
			return [
				element('p', {}, [element('strong', {}, [text(oneLine(textOf(title)))])]),
				...transform(body?.children ?? [], pageUrl),
			];
		}
		if (classes.includes('actions') && node.children.some((child) => hasClass(child, 'sl-link-button'))) {
			const buttons = node.children.filter((child) => hasClass(child, 'sl-link-button'));
			return [element('ul', {}, buttons.map((button) => element('li', {}, transform([button], pageUrl))))];
		}
		if (classes.includes('sl-link-card')) {
			const anchor = select('a[href]', node);
			const description = oneLine(textOf(select('.description', node)));
			return [
				element('p', {}, [
					element('a', { href: absolute(anchor.properties.href, pageUrl) }, [text(oneLine(textOf(anchor)))]),
					text(`: ${description}`),
				]),
			];
		}
		const properties = { ...node.properties };
		if (node.tagName === 'a' && properties.href !== undefined) properties.href = absolute(properties.href, pageUrl);
		if (node.tagName === 'img' && properties.src !== undefined) properties.src = absolute(properties.src, pageUrl);
		return [{ ...node, properties, children: transform(node.children, pageUrl) }];
	});
}

// Rewrites what starlight-openapi renders for an operation, which lays out each
// fact in a box of its own and so converts to a paragraph per word, into the
// lines a reader of Markdown expects: the method and path as one code line, each
// server's URL under its label, a tag's operations as a list of method and link,
// a security scheme's facts as a label and a value, the media type labeled, the
// schemas a body may take numbered, and a schema as a nested list, one item per
// property, its type, tags and required on the property's line and its
// description after them. Returns undefined for anything else.
function openAPIElement(node, pageUrl) {
	const classes = node.properties.className ?? [];
	if (classes.includes('sl-openapi-operation-description')) {
		const method = oneLine(textOf(select('.sl-openapi-operation-method-badge', node)));
		const path = oneLine(textOf(select('.sl-openapi-operation-method-path', node)));
		const result = [element('p', {}, [element('code', {}, [text(`${method} ${path}`)])])];
		const snippets = selectAll('.sl-openapi-snippet', node);
		const label = oneLine(textOf(select('.sl-openapi-snippet-picker-value', node)));
		if (snippets.length > 0 && label !== '') result.push(element('p', {}, [element('em', {}, [text(label)])]));
		for (const snippet of snippets) result.push(...transform(snippet.children, pageUrl));
		return result;
	}
	if (classes.includes('sl-openapi-overview-navigation-links')) {
		const links = node.children.filter((child) => hasClass(child, 'sl-openapi-overview-navigation-link'));
		return [
			element(
				'ul',
				{},
				links.map((link) => {
					const method = oneLine(textOf(select('.sl-openapi-operation-method-badge', link)));
					const content = select('.sl-openapi-overview-navigation-link-content', link);
					return element('li', {}, [element('code', {}, [text(method)]), text(' '), ...transform(content?.children ?? [], pageUrl)]);
				}),
			),
		];
	}
	if (classes.includes('sl-openapi-operation-description-urls')) {
		return selectAll('label', node).map((label) => {
			const url = select('input', label)?.properties.value;
			const name = oneLine(textOf(label));
			return element('p', {}, url === undefined ? [text(name)] : [text(`${name}: `), element('code', {}, [text(String(url))])]);
		});
	}
	if (classes.includes('sl-openapi-content-picker-select')) return [];
	if (node.properties.role === 'tabpanel' && node.properties.dataOpenapiContentType !== undefined) {
		const result = [
			element('p', {}, [text('Media type: '), element('code', {}, [text(String(node.properties.dataOpenapiContentType))])]),
		];
		let alternatives = false;
		for (const child of node.children) {
			if (alternatives && child.type === 'element' && child.tagName === 'starlight-tabs') {
				result.push(...schemaAlternatives(child, pageUrl));
				alternatives = false;
				continue;
			}
			if (hasClass(child, 'sl-openapi-schema-objects')) alternatives = true;
			result.push(...transform([child], pageUrl));
		}
		return result;
	}
	if (classes.includes('sl-openapi-text')) {
		const label = oneLine(node.children.filter((child) => !hasClass(child, 'sl-openapi-tag')).map(textOf).join(''));
		const tags = selectAll('.sl-openapi-tag', node).map((tag) => [element('code', {}, [text(oneLine(textOf(tag)))])]);
		return [element('p', {}, [text(`${label} `), ...joined(tags)])];
	}
	if (classes.includes('sl-openapi-schema-object-root')) {
		const summary = node.children.find((child) => child.type === 'element' && child.tagName === 'summary');
		const facts = schemaFacts(summary);
		const rest = node.children.filter((child) => child !== summary);
		return [...(facts.length > 0 ? [element('p', {}, [text('Type: '), ...joined(facts)])] : []), ...transform(rest, pageUrl)];
	}
	if (classes.includes('sl-openapi-keys')) {
		const keys = node.children.filter((child) => hasClass(child, 'sl-openapi-key'));
		return [element('ul', { dataLlmsSchema: true }, keys.map((key) => schemaKey(key, pageUrl)))];
	}
	if (classes.includes('sl-openapi-request-body-required')) return [text(' (required)')];
	return undefined;
}

// One property of a schema as a list item, on one line: its name, then in
// parentheses its type, its tags and whether it is required, then its
// description's paragraphs and any labeled row of tags, such as its allowed
// values, each as a sentence; then any other block of its description, and the
// properties of an object or of an array's items as a nested list. Keeping
// paragraphs on the line keeps the list tight, a blank line between items being
// what one item of two paragraphs would cost every item of its list.
function schemaKey(key, pageUrl) {
	const name = key.children.find((child) => hasClass(child, 'sl-openapi-key-name'));
	const description = key.children.find((child) => hasClass(child, 'sl-openapi-key-description'));
	const facts = [];
	const blocks = [];
	const labeled = [];
	const nested = [];
	for (const part of description?.children ?? []) {
		if (part.type !== 'element') continue;
		if (part.tagName === 'details') {
			const summary = part.children.find((child) => child.type === 'element' && child.tagName === 'summary');
			const items = schemaFacts(summary);
			const type = facts[0] && oneLine(facts[0].map(textOf).join(''));
			const item = items[0] && oneLine(items[0].map(textOf).join(''));
			if (!type) facts.push(...items);
			else if (item && !type.includes(item)) facts[0] = [...facts[0], text(' of '), ...items[0]];
			nested.push(...transform(part.children.filter((child) => child !== summary), pageUrl));
		} else if (hasClass(part, 'sl-openapi-markdown')) {
			blocks.push(...transform(part.children, pageUrl).filter((child) => child.type === 'element'));
		} else if (hasClass(part, 'sl-openapi-tags')) {
			const label = oneLine(part.children.filter((child) => child.type === 'text').map((child) => child.value).join(''));
			if (label === '') {
				facts.push(...schemaFacts(part));
			} else {
				const tags = selectAll('.sl-openapi-tag', part).map((tag) => [element('code', {}, [text(oneLine(textOf(tag)))])]);
				labeled.push([text(`${label} `), ...joined(tags)]);
			}
		} else {
			facts.push(...schemaFacts(part));
		}
	}
	for (const marker of name?.children ?? []) {
		if (marker.type === 'element' && marker.tagName !== 'strong') facts.push([text(oneLine(textOf(marker)))]);
	}
	const line = [element('code', {}, [text(oneLine(textOf(select('strong', name ?? key))))])];
	if (facts.length > 0) line.push(text(' ('), ...joined(facts), text(')'));
	const sentences = [...blocks.filter((block) => block.tagName === 'p').map((block) => block.children), ...labeled];
	sentences.forEach((sentence, index) => {
		const before = oneLine(line.map(textOf).join(''));
		line.push(text(index === 0 && blocks[0]?.tagName === 'p' ? ': ' : /[.!?:]$/.test(before) ? ' ' : '. '), ...sentence);
	});
	const rest = blocks.filter((block) => block.tagName !== 'p');
	return element('li', {}, [element('p', {}, line), ...rest, ...nested]);
}

// The schemas a body may take, each one a tab starlight-openapi labels with its
// type alone, as numbered options: tabs labeled object, object and object would
// read as one schema said three times.
function schemaAlternatives(node, pageUrl) {
	const labels = selectAll('[role=tablist] [role=tab]', node).map((tab) => oneLine(textOf(tab)));
	const panels = node.children.filter((child) => child.type === 'element' && child.properties.role === 'tabpanel');
	return panels.flatMap((panel, index) => [
		element('p', {}, [
			element('strong', {}, [text(`Option ${index + 1}`)]),
			...(labels[index] ? [text(' ('), element('code', {}, [text(labels[index])]), text(')')] : []),
		]),
		...transform(panel.children, pageUrl),
	]);
}

// The type and tags an element renders, in its order, each as inline nodes: a
// type as code, and a tag as its text, or as code when it holds more than
// words, such as a pattern or a bound, which Markdown would escape.
function schemaFacts(node) {
	if (!node) return [];
	return selectAll('.sl-openapi-type, .sl-openapi-tag', node).map((fact) => {
		const value = oneLine(textOf(fact));
		const code = hasClass(fact, 'sl-openapi-type') || /[^\p{L}\p{N}\s:.,-]/u.test(value);
		return [code ? element('code', {}, [text(value)]) : text(value)];
	});
}

// A schema's list as Markdown, written tight: an item spreads out only when it
// holds a paragraph besides its property's line, since one line and a nested
// list read as one item. Any other list is converted as the converter would.
function schemaList(state, node) {
	const list = defaultHandlers.ul(state, node);
	if (node.properties.dataLlmsSchema) {
		for (const item of list.children) item.spread = item.children.filter((child) => child.type !== 'list').length > 1;
		list.spread = list.children.some((item) => item.spread);
	}
	return list;
}

function joined(runs) {
	return runs.flatMap((run, index) => (index === 0 ? run : [text(', '), ...run]));
}

function hasClass(node, name) {
	return node.type === 'element' && (node.properties.className ?? []).includes(name);
}

function absolute(href, pageUrl) {
	return new URL(String(href), pageUrl).href;
}

function codeFrame(node) {
	const pre = select('pre', node);
	if (!pre) return [];
	const lines = selectAll('.ec-line', pre);
	const code = lines.length > 0 ? lines.map(textOf).join('\n') : textOf(pre);
	const language = pre.properties.dataLanguage;
	const result = [];
	const caption = oneLine(textOf(select('figcaption .title', node)));
	if (caption !== '') result.push(element('p', {}, [element('em', {}, [text(caption)])]));
	result.push(
		element('pre', {}, [element('code', language ? { className: [`language-${language}`] } : {}, [text(code)])]),
	);
	return result;
}

function tabs(node, pageUrl) {
	const labels = selectAll('[role=tablist] [role=tab]', node).map((tab) => oneLine(textOf(tab)));
	const panels = node.children.filter((child) => child.type === 'element' && child.properties.role === 'tabpanel');
	return panels.flatMap((panel, index) => [
		element('p', {}, [element('strong', {}, [text(labels[index] ?? '')])]),
		...transform(panel.children, pageUrl),
	]);
}

// The text a page renders, as the pieces the sync check looks for: the text of
// each block, as { text, key }, key being its letters and digits.
function renderedText(content) {
	const pieces = new Map();
	let buffer = '';
	const flush = () => {
		const key = squash(buffer);
		if (key !== '' && !pieces.has(key)) pieces.set(key, oneLine(buffer));
		buffer = '';
	};
	const walk = (node) => {
		if (node.type === 'text') {
			buffer += node.value;
			return;
		}
		const block = node.type === 'element' && !inlineElements.has(node.tagName);
		if (block) flush();
		for (const child of node.children ?? []) walk(child);
		if (block) flush();
	};
	walk(content);
	flush();
	return [...pieces].map(([key, text]) => ({ key, text }));
}

// The entries of llms.txt: each list item that opens with a link, as
// { url, title, description }.
function indexEntries(tree) {
	const entries = [];
	const walk = (node) => {
		if (node.type === 'listItem') {
			const [first] = node.children;
			if (first?.type === 'paragraph' && first.children[0]?.type === 'link') {
				const [anchor, ...rest] = first.children;
				entries.push({
					url: anchor.url,
					title: oneLine(toString(anchor, textOptions)),
					description: oneLine(rest.map((child) => toString(child, textOptions)).join('')).replace(/^:\s*/, ''),
				});
			}
		}
		for (const child of node.children ?? []) walk(child);
	};
	walk(tree);
	return entries;
}

// The head and entries of llms-full.txt: every node preceding the first page's
// entry as head, that entry's heading as firstEntry, and each top-level heading
// followed by its Source line holding everything up to the next, as
// { url, title, text }.
function parseFull(markdown) {
	const nodes = fromMarkdown(markdown).children;
	const sourceOf = (index) => {
		const [heading, next] = [nodes[index], nodes[index + 1]];
		if (heading.type !== 'heading' || heading.depth !== 1 || next?.type !== 'paragraph') return undefined;
		return /^Source: (\S+)$/.exec(toString(next, textOptions))?.[1];
	};
	const head = [];
	const entries = [];
	let firstEntry;
	for (let index = 0; index < nodes.length; index++) {
		const url = sourceOf(index);
		if (url === undefined) {
			if (entries.length === 0) head.push(nodes[index]);
			else entries.at(-1).body.push(nodes[index]);
			continue;
		}
		if (firstEntry === undefined) firstEntry = nodes[index];
		entries.push({ url, title: oneLine(toString(nodes[index], textOptions)), body: [] });
		index++;
	}
	return {
		head,
		firstEntry,
		entries: entries.map(({ url, title, body }) => ({
			url,
			title,
			text: toString({ type: 'root', children: body }, textOptions),
		})),
	};
}

function isExactParagraph(node, markdown, expected) {
	return (
		node?.type === 'paragraph' &&
		node.position?.start.column === 1 &&
		markdown.slice(node.position.start.offset, node.position.end.offset) === expected
	);
}

function isBaseUrl(node) {
	return node?.type === 'paragraph' && /^Base URL: \S+$/.test(toString(node, textOptions));
}

function hasReleaseSentence(node) {
	return /\bThese docs describe Goiabada\b/i.test(oneLine(toString(node, textOptions)));
}

// Checks llms.txt's head against expected (the release sentence, or null when
// no version was given). When expected is set, the exact sentence must sit
// right after the title and summary (and an optional Base URL line), with no
// extra release sentence in the preamble or outside page-entry list items. When
// expected is null, no release sentence may appear in the preamble or outside
// page-entry list items.
function checkIndexHead(markdown, tree, expected, findings) {
	const nodes = tree.children;
	const firstSection = nodes.findIndex((node) => node.type === 'heading' && node.depth === 2);
	const preambleEnd = firstSection === -1 ? nodes.length : firstSection;
	const checkUnexpected = (skip, message) => {
		for (let index = 0; index < nodes.length; index++) {
			if (index === skip) continue;
			const node = nodes[index];
			if (index < preambleEnd || node.type !== 'list') {
				if (hasReleaseSentence(node)) {
					findings.push(`${indexFile}: ${message}: "${oneLine(toString(node, textOptions))}"`);
				}
				continue;
			}
			for (const item of node.children ?? []) {
				const [first] = item.children ?? [];
				const isPageEntry = first?.type === 'paragraph' && first.children[0]?.type === 'link';
				if (!isPageEntry && hasReleaseSentence(item)) {
					findings.push(`${indexFile}: ${message}: "${oneLine(toString(item, textOptions))}"`);
				}
			}
		}
	};

	if (expected === null) {
		checkUnexpected(-1, 'unexpected release sentence when no version was given');
		return;
	}
	const head = nodes.slice(0, preambleEnd);
	let slot = 2;
	if (isBaseUrl(head[slot])) slot = 3;
	const valid =
		head[0]?.type === 'heading' &&
		head[0].depth === 1 &&
		head[1]?.type === 'blockquote' &&
		isExactParagraph(head[slot], markdown, expected) &&
		!head.slice(slot + 1).some(isBaseUrl);
	if (!valid) {
		findings.push(`${indexFile}: head lacks the release sentence after the title and summary: "${expected}"`);
		return;
	}
	checkUnexpected(slot, 'unexpected extra release sentence');
}

// Checks the raw prefix before the first page's entry in llms-full.txt: when
// expected is set, only the exact release sentence starting at byte 0 followed
// by a blank line before the first entry; when null, nothing at all.
function checkFullHead(markdown, head, firstEntry, expected, findings) {
	const prefix = firstEntry ? markdown.slice(0, firstEntry.position.start.offset) : markdown;
	if (expected === null) {
		if (prefix !== '') {
			const preview = oneLine(toString({ type: 'root', children: head }, textOptions));
			findings.push(
				preview
					? `${fullFile}: unexpected text before the first entry when no version was given: "${preview}"`
					: `${fullFile}: unexpected content before the first entry when no version was given`,
			);
		}
		return;
	}
	const valid = firstEntry ? prefix === `${expected}\n\n` : prefix === `${expected}\n`;
	if (!valid) {
		findings.push(`${fullFile}: head must be only the release sentence before the first entry: "${expected}"`);
	}
}

function readText(path) {
	try {
		return readFileSync(path, 'utf8');
	} catch (error) {
		throw new Error(`cannot read ${path}: ${error.message}`);
	}
}

function canonical(url) {
	try {
		return new URL(url).href;
	} catch {
		return url;
	}
}

// Every way llms.txt and llms-full.txt in distDir disagree with the pages there
// or with release, as one line each. Throws when there is no page to check, or
// a file cannot be read.
export function findLlmsProblems({ distDir, site, release = null }) {
	const pages = readPages(distDir, site);
	if (pages.length === 0) {
		throw new Error(`found no built page under ${distDir}: the llms check reached nothing`);
	}
	const byUrl = new Map(pages.map((page) => [page.url, page]));
	const expected = releaseSentence(release);
	const findings = [];

	const check = (file, entries, checkEntry) => {
		const named = new Set();
		for (const entry of entries) {
			const page = byUrl.get(canonical(entry.url));
			if (!page) {
				findings.push(`${file}: the entry ${entry.url} names no built page`);
				continue;
			}
			named.add(page.url);
			if (entry.title !== page.title) {
				findings.push(`${file}: the entry ${page.url} lacks the title its page renders: "${page.title}"`);
			}
			checkEntry(entry, page);
		}
		for (const page of pages) {
			if (!named.has(page.url)) findings.push(`${file} has no entry for the page ${page.url}`);
		}
	};

	const indexMarkdown = readText(join(distDir, indexFile));
	const indexTree = fromMarkdown(indexMarkdown);
	checkIndexHead(indexMarkdown, indexTree, expected, findings);
	check(indexFile, indexEntries(indexTree), (entry, page) => {
		if (!page.description) {
			findings.push(`llms.txt: the page ${page.url} renders no description, neither a description meta tag nor a paragraph`);
		} else if (entry.description !== page.description) {
			findings.push(`llms.txt: the entry ${page.url} lacks the description its page renders: "${page.description}"`);
		}
	});

	const fullMarkdown = readText(join(distDir, fullFile));
	const full = parseFull(fullMarkdown);
	checkFullHead(fullMarkdown, full.head, full.firstEntry, expected, findings);
	check(fullFile, full.entries, (entry, page) => {
		const entryText = squash(entry.text);
		for (const piece of renderedText(page.content)) {
			if (!entryText.includes(piece.key)) {
				findings.push(`llms-full.txt: the entry ${page.url} lacks text its page renders: "${piece.text}"`);
			}
		}
	});
	return findings;
}

// Throws an error naming every disagreement between the llms files in distDir
// and the pages or release version there.
export function assertLlmsFiles({ distDir, site, release = null }) {
	const findings = findLlmsProblems({ distDir, site, release });
	if (findings.length > 0) {
		throw new Error(
			`the llms files and the pages disagree in ${findings.length} place(s):\n${findings.map((f) => `  ${f}`).join('\n')}`,
		);
	}
}
