// The site's own checks, run once `astro build` has written every page. A check
// that throws fails the build, so the docs image cannot be built past one.

import { fileURLToPath } from 'node:url';

import { assertApiReferenceLinks } from './api-reference-links.mjs';
import { assertContentSecurityPolicy, writeContentSecurityPolicy } from './csp.mjs';
import { assertLlmsFiles, writeLlmsFiles } from './llms.mjs';
import { assertConsentOnEveryPage, assertNoOffSiteLoads } from './privacy.mjs';
import { assertReleaseOnEveryPage } from './release.mjs';
import { assertShippedLinks } from './shipped-links.mjs';

// srcDir is the repository's src/ directory, whose code the shipped-link check
// reads. llms holds the title and one-line summary that head llms.txt.
// apiReferences, when given, maps each generated API reference to the base it is
// published under, and every link into one is checked against the built pages.
// No page or stylesheet may load anything from another site. privacyPage, when
// given, is the Privacy page's path, and every page must carry the consent prompt
// and the footer's links to it and to Cookie settings. release, when given, is
// the parsed DOCS_VERSION / DOCS_LATER_CHANGES value: both llms files state it
// in their head, and every page must carry that exact footer release line and
// link; when omitted or null, both llms files omit the sentence and no page may
// carry a footer release line. Last, every page gets its Content-Security-Policy, holding the
// hashes of its inline scripts and style elements, and starts with a byte order
// mark in place of its charset meta, which the policy would push past HTML's
// first 1024 bytes; so no step may change a page after this one. The check then
// reads the policies back.
export default function buildChecks({ srcDir, llms, apiReferences, privacyPage, release = null }) {
	let site;
	return {
		name: 'goiabada-build-checks',
		hooks: {
			'astro:config:done': ({ config }) => {
				site = config.site;
			},
			'astro:build:done': ({ dir, logger }) => {
				const distDir = fileURLToPath(dir);
				if (!site) throw new Error("the llms files need the site's URL: set site in astro.config.mjs");
				const pages = writeLlmsFiles({ distDir, site, title: llms.title, summary: llms.summary, release });
				assertLlmsFiles({ distDir, site, release });
				logger.info(`llms.txt and llms-full.txt hold all ${pages} pages`);

				const links = assertShippedLinks({ distDir, srcDir });
				logger.info(`${links.length} goiabada.dev links in shipped code name a built page`);

				if (apiReferences) {
					const bases = Object.values(apiReferences);
					const apiLinks = assertApiReferenceLinks({ distDir, site, bases });
					logger.info(`${apiLinks} links into the generated API reference name a built page`);
				}

				const loads = assertNoOffSiteLoads({ distDir, site });
				logger.info(`${loads.pages} pages and ${loads.stylesheets} stylesheets load nothing from another site`);

				if (privacyPage) {
					const consentPages = assertConsentOnEveryPage({ distDir, site, privacyPage });
					logger.info(`${consentPages} pages carry the consent prompt and the footer's Privacy and Cookie settings links`);
				}

				const releasePages = assertReleaseOnEveryPage({ distDir, release });
				logger.info(
					release
						? `${releasePages} pages carry the footer release line "${release.text}"`
						: `${releasePages} pages carry no footer release line`,
				);

				writeContentSecurityPolicy({ distDir });
				const cspPages = assertContentSecurityPolicy({ distDir });
				logger.info(`${cspPages} pages carry a Content-Security-Policy that lists each of their inline scripts and style elements, and declare their encoding in time`);
			},
		},
	};
}
