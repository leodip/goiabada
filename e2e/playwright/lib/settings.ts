// The settings pages change what the whole instance shares, so a test changing one takes the form's
// values first and puts them back afterwards, pass or fail. Those tests live in *.system.ts files, which
// run alone (playwright.config.ts).
import { expect, type Page } from "@playwright/test";
import { confirmDialog } from "./admin-console";
import { restoreBaselineBrand } from "./brands";
import { restoreBaselineEmailTemplates } from "./email-templates";
import { env } from "./environment";

type FormValues = Record<string, string | boolean>;

const durationUnitMultipliers: Record<string, number> = {
  seconds: 1,
  minutes: 60,
  hours: 3600,
  days: 86400,
  weeks: 604800,
  months: 2592000,
};

const settingsFormSelector = 'main form.panel[method="post"]';

// The values of a settings page's named fields: text and selects by value, checkboxes by state, a
// group of radios by the value chosen. Exact duration controls ([data-duration-field]) are read
// back as exact seconds under their data-duration-key so baselines, restores and expiry assertions
// never weaken to accommodate display units (#1204). Password and hidden fields are left out.
export async function readSettingsForm(page: Page, path: string): Promise<FormValues> {
  await page.goto(`${env.adminUrl}${path}`);
  return page
    .locator(settingsFormSelector)
    .first()
    .evaluate((form, multipliers) => {
      const values: Record<string, string | boolean> = {};
      const durationFieldNames = new Set<string>();
      for (const container of Array.from(form.querySelectorAll<HTMLElement>("[data-duration-field]"))) {
        const key = container.dataset.durationKey;
        const amountId = container.dataset.durationAmountId;
        const amountEl = amountId ? (document.getElementById(amountId) as HTMLInputElement | null) : null;
        const selectEl = container.querySelector<HTMLSelectElement>("[data-duration-unit-select]");
        const hiddenEl = container.querySelector<HTMLInputElement>("[data-duration-unit-input]");
        if (!key || !amountEl) continue;
        durationFieldNames.add(amountEl.name);
        if (selectEl) durationFieldNames.add(selectEl.name);
        const unit = selectEl && !selectEl.disabled ? selectEl.value : (hiddenEl?.value ?? "seconds");
        const mult = multipliers[unit];
        const raw = amountEl.value.trim();
        if (mult && /^[+-]?[0-9]+$/.test(raw)) {
          values[key] = String(Number(raw) * mult);
        } else {
          values[key] = raw;
        }
      }
      for (const element of Array.from(form.querySelectorAll("input[name], select[name]"))) {
        const field = element as HTMLInputElement | HTMLSelectElement;
        if (field instanceof HTMLInputElement && ["hidden", "password", "file"].includes(field.type)) continue;
        if (durationFieldNames.has(field.name)) continue;
        if (field instanceof HTMLInputElement && field.type === "radio") {
          if (field.checked) values[field.name] = field.value;
          continue;
        }
        values[field.name] = field instanceof HTMLInputElement && field.type === "checkbox" ? field.checked : field.value;
      }
      return values;
    }, durationUnitMultipliers);
}

// Fills a settings page's fields with these values, leaving the others as they are. Exact duration
// controls keyed by their seconds key (e.g. tokenExpirationInSeconds) clear the amount, switch to
// seconds, and enter the exact whole number of seconds so any exact duration can be filled cleanly
// (#1204). A switch can show or hide others (self-registration its email verification, sending email
// the server's fields), so the fields are set last to first, skipping one that is hidden or
// disabled, and again until each is set or none can be.
export async function fillSettingsForm(page: Page, values: FormValues) {
  const form = page.locator(settingsFormSelector).first();
  let pending = Object.entries(values).reverse();
  while (pending.length > 0) {
    const skipped: typeof pending = [];
    for (const [name, value] of pending) {
      const durationContainer = form.locator(`[data-duration-field][data-duration-key="${name}"]`);
      if ((await durationContainer.count()) > 0) {
        const amountInput = durationContainer.locator('input[type="text"]');
        const unitSelect = durationContainer.locator("[data-duration-unit-select]");
        if (!(await amountInput.isVisible()) || (await amountInput.isDisabled())) {
          skipped.push([name, value]);
          continue;
        }
        await amountInput.fill("");
        if ((await unitSelect.isVisible()) && !(await unitSelect.isDisabled())) {
          await unitSelect.selectOption("seconds");
        }
        await amountInput.fill(String(value));
        continue;
      }

      const named = form.locator(`[name="${name}"]`);
      const isRadio = (await named.first().getAttribute("type")) === "radio";
      const field = isRadio ? form.locator(`[name="${name}"][value="${value}"]`) : named.first();
      if (!(await field.isVisible()) || (await field.isDisabled())) {
        skipped.push([name, value]);
        continue;
      }
      if (isRadio) await field.check();
      else if (typeof value === "boolean") await field.setChecked(value);
      else if ((await field.evaluate((e) => e.tagName)) === "SELECT") await field.selectOption(value);
      else await field.fill(value);
    }
    if (skipped.length === pending.length) throw new Error(`fields that stay hidden or disabled: ${skipped.map(([n]) => n).join(", ")}`);
    pending = skipped;
  }
}

// Saves a settings page and waits for "Settings saved.", answering Save when the page first asks
// (an issuer change, email turned off) or confirming a server-rendered review page (remembered
// browsers disabled or shortened).
export async function saveSettings(page: Page) {
  await page.locator("#btnSave").click();
  const saved = page.getByText("Settings saved.", { exact: true });
  const asked = page.locator("dialog[open]");
  const reviewConfirm = page.locator("#btnConfirm");
  await expect(saved.or(asked).or(reviewConfirm).first()).toBeVisible();
  if (await asked.isVisible()) await confirmDialog(page);
  else if (await reviewConfirm.isVisible()) await reviewConfirm.click();
  await expect(saved).toBeVisible();
}

// Runs body, then puts the page's fields back as they were before it, whatever happened.
export async function withSettingsRestored(page: Page, path: string, body: () => Promise<void>) {
  const before = await readSettingsForm(page, path);
  try {
    await body();
  } finally {
    const now = await readSettingsForm(page, path);
    const changed = Object.fromEntries(Object.entries(before).filter(([name, value]) => now[name] !== value));
    if (Object.keys(changed).length > 0) {
      await fillSettingsForm(page, changed);
      await saveSettings(page);
    }
  }
}

// The settings every run starts from, page by page, for the fields the tests change: those the
// instance was seeded with (src/authserver/internal/bootstrap/seed.go), and email sent through the
// environment's Mailpit (e2e/infra/remote-prepare.sh), which the auth server reaches as mailpit:1025.
// The Turnstile challenge is off, as the migration leaves it: on, it would refuse every sign-in a
// test makes without solving it. The app name and the issuer are left alone: the tests restore what
// they change of those, and the issuer is the deployment's own.
const baseline: Record<string, FormValues> = {
  "/admin/settings/general": {
    passwordPolicy: "nist",
    selfRegistrationEnabled: false,
    selfRegistrationRequiresEmailVerification: true,
    dynamicClientRegistrationEnabled: false,
    pkceRequired: true,
    implicitFlowEnabled: false,
    ropcFlowEnabled: false,
    accountDeletionEnabled: true,
    accountHubEnabled: true,
  },
  "/admin/settings/remember-browser": {
    adminVerification: "trust",
    rememberBrowserEnabled: "true",
    lifetimeDays: "30",
  },
  "/admin/settings/sessions": {
    userSessionIdleTimeoutInSeconds: "7200",
    userSessionMaxLifetimeInSeconds: "86400",
    maxUserSessionsPerUser: "20",
    keepSignedIn: "ask",
    keepSignedInIdleTimeoutInSeconds: "604800",
    keepSignedInMaxLifetimeInSeconds: "2592000",
  },
  "/admin/settings/tokens": {
    tokenExpirationInSeconds: "300",
    refreshTokenOfflineIdleTimeoutInSeconds: "2592000",
    refreshTokenOfflineMaxLifetimeInSeconds: "31536000",
    includeOpenIDConnectClaimsInAccessToken: false,
    includeOpenIDConnectClaimsInIdToken: true,
  },
  "/admin/settings/audit-logs": { auditLogsInConsoleEnabled: true, auditLogsInDatabaseEnabled: true, auditLogRetentionDays: "180" },
  "/admin/settings/email": {
    smtpEnabled: true,
    hostOrIP: "mailpit",
    port: "1025",
    smtpEncryption: "none",
    username: "",
    fromName: "Goiabada e2e",
    fromEmail: "noreply@goiabada.dev",
  },
  "/admin/settings/turnstile": { turnstileEnabled: false },
};

// Puts every page's baseline values back where they differ, the seeded brand back as the default,
// automatic on Blueberry (lib/brands.ts), and every email template back to its built-in text
// (lib/email-templates.ts), and returns what it had to change: a run whose restore failed half way
// would otherwise leave the next run testing against other settings. A freshly built environment has
// no SMTP set up, so the first run sets it up here.
export async function restoreBaselineSettings(page: Page): Promise<string[]> {
  const drifted: string[] = await restoreBaselineBrand(page);
  drifted.push(...(await restoreBaselineEmailTemplates(page)));
  for (const [path, values] of Object.entries(baseline)) {
    const now = await readSettingsForm(page, path);
    const changed = Object.fromEntries(Object.entries(values).filter(([name, value]) => now[name] !== value));
    if (Object.keys(changed).length === 0) continue;
    drifted.push(...Object.keys(changed).map((name) => `${path}: ${name}`));
    await fillSettingsForm(page, changed);
    await saveSettings(page);
  }
  return drifted;
}
