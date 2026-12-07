// axe-core over a page in each of its states, in the light and the dark scheme, against the WCAG 2.2
// A and AA rules. tests/accessibility walks every page through it, its states built from the shapes at
// the end of this file.
import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { cancelDialog } from "./admin-console";
import { expectPreviewDrawn } from "./brands";
import { expect, test } from "./fixtures";

const wcagTags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
// The only two WCAG 2.2 A/AA axe rules that read colors (cat.color). Both applications' dark blocks
// in ui.css set only color-scheme, color variables, two shadows, and the select chevron SVG at the
// same size, and no template uses dark:, so light runs all 70 WCAG 2.2 A/AA rules and dark runs
// these two.
const darkColorRules = ["color-contrast", "link-in-text-block"];

// A page in one state: reach brings the page there and waits for what shows it is there; leave, when
// given, closes what the state opened, such as a dialog, before the next state.
export interface State {
  name: string;
  reach: () => Promise<void>;
  leave?: () => Promise<void>;
}

// Every violation axe finds on the page as it stands, one line per element: the state, the scheme
// and the page's address, then the rule, the element and what the rule asks, so a red run says what
// to fix and where. The seeded default brand is automatic, which follows the device, so the emulated
// scheme is what draws the page light or dark.
export async function axeViolations(page: Page, state: string): Promise<string[]> {
  await page.waitForLoadState("load");
  // Scrolled by what the state did, a page can sit under the sticky header, which axe then reads as
  // covering the targets beneath it.
  await page.evaluate(() => window.scrollTo(0, 0));
  const address = new URL(page.url());
  const where = `${address.origin}${address.pathname}${address.search}`;
  expect.soft(await page.locator("html").getAttribute("data-theme"), `${state}: the default brand is automatic`).toBeNull();
  const found: string[] = [];
  let injected = await page.evaluate(() => typeof (window as { axe?: unknown }).axe === "object");
  for (const colorScheme of ["light", "dark"] as const) {
    // Reduced motion, so no transition is caught half way between the schemes' colours.
    await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
    // Legacy mode runs axe in the page itself rather than gathering its results in a blank page of
    // its own, which no page here needs, having no frames. Reuse window.axe once injected into the
    // document instead of re-evaluating the bundle on every analyze() call, and keep only violation
    // details (every selected rule still runs; only passing/inapplicable node summaries are skipped).
    const builder = new AxeBuilder({ page, ...(injected ? { axeSource: "void 0;" } : {}) })
      .options({ resultTypes: ["violations"] })
      .setLegacyMode(true);
    const { violations } = await (colorScheme === "light" ? builder.withTags(wcagTags) : builder.withRules(darkColorRules)).analyze();
    injected = true;
    for (const violation of violations) {
      for (const node of violation.nodes) {
        const target = node.target.map((part) => (Array.isArray(part) ? part.join(" >>> ") : part)).join(" ");
        found.push(`${state}, ${colorScheme} (${where}): ${violation.id} at ${target}: ${violation.help}`);
      }
    }
  }
  return found;
}

// Brings the page to each state in turn and checks it, each a step of its own. A violation fails the
// test without stopping it, so one run lists every violation; a state that cannot be reached stops it.
export async function checkStates(page: Page, states: State[]) {
  for (const state of states) {
    await test.step(state.name, async () => {
      await state.reach();
      expect.soft(await axeViolations(page, state.name), `WCAG 2.2 A and AA violations on ${state.name}`).toEqual([]);
      await state.leave?.();
    });
  }
}

// The page at this address, answered there with this status.
export function at(page: Page, name: string, url: string, status = 200): State {
  return {
    name,
    reach: async () => {
      const response = await page.goto(url);
      expect(response?.status(), url).toBe(status);
      await expect(page).toHaveURL(url);
    },
  };
}

// A page whose heading says it is the one reached.
export function titled(page: Page, name: string, heading: string, act: () => Promise<unknown>): State {
  return {
    name,
    reach: async () => {
      await act();
      await expect(page.getByRole("heading", { level: 1, name: heading, exact: true })).toBeVisible();
    },
  };
}

// A submission refused at the field it is about, which the page marks invalid.
export function refused(page: Page, name: string, field: string, act: () => Promise<unknown>): State {
  return {
    name,
    reach: async () => {
      await act();
      await expect(page.locator(`#${field}`)).toHaveAttribute("aria-invalid", "true");
    },
  };
}

// A save answered with the page's notice that it worked. The brand editor's preview samples draw the
// same notice in their Messages view (#815 decision 10), which is not the page's.
export function saved(page: Page, name: string, act: () => Promise<unknown>): State {
  return {
    name,
    reach: async () => {
      await act();
      await expect(page.locator(".panel-body > .notice-positive:not(.brand-sample *)")).toBeVisible();
    },
  };
}

// A notice a script writes in a status region, the answer to something done in the page.
export function says(page: Page, name: string, region: string, act: () => Promise<unknown>): State {
  return {
    name,
    reach: async () => {
      await act();
      await expect(page.locator(`#${region} .notice`)).toBeVisible();
    },
  };
}

// A confirmation open: a removal's or a save's. It is answered with Cancel once checked.
export function asks(page: Page, name: string, act: () => Promise<unknown>): State {
  return {
    name,
    reach: async () => {
      await act();
      await expect(page.locator("dialog[open]")).toBeVisible();
    },
    leave: () => cancelDialog(page),
  };
}

// A state of the brand editor, reached once its preview is drawn: a sample styled and shown, the
// switch and the sentences as the appearance has them, so axe reads the page as it is used (#811).
export function withBrandPreview(page: Page, state: State): State {
  return {
    ...state,
    reach: async () => {
      await state.reach();
      await expectPreviewDrawn(page);
    },
  };
}
