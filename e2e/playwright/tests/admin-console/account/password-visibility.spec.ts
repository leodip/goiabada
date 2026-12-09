// Every password field in the console has a Show button beside it (#722). Pressing it shows the
// text, the button then reads Hide, and a status region says "Shown" or "Hidden", which every
// screen reader speaks. Each button names the field it shows. The field goes back to dots when its
// form is sent and when the browser brings the page back. Every password field template follows
// this convention (see docs/development/ui.md); the toggle script behavior is also covered by
// src/adminconsole/web/utils_password_toggle_test.go.
import type { Locator, Page } from "@playwright/test";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { watchPasswordFieldsAsSent } from "../../../lib/submission";

// The status region the script adds beside the field, right after the field's row.
function statusOf(page: Page, fieldId: string): Locator {
  return page.locator(`.input-row:has(#${fieldId}) + [role="status"]`);
}

// The button named name is shown, reads Show, and controls the field with id fieldId.
async function expectShowButton(page: Page, name: string, fieldId: string) {
  const button = page.getByRole("button", { name, exact: true });
  await expect(button).toBeVisible();
  await expect(button).toHaveText("Show");
  await expect(button).toHaveAttribute("aria-controls", fieldId);
  await expect(page.locator(`#${fieldId}`)).toHaveAttribute("type", "password");
}

test("Change password: Enter, Space, pointer selection, pageshow, and form submit toggle and reset password fields", async ({
  browser,
  users,
}) => {
  const user = await users.create();
  const own = await signInToConsole(browser, user, "/account/change-password");
  const page = own.page;
  await expectShowButton(page, "Show current password", "currentPassword");
  await expectShowButton(page, "Show new password", "newPassword");
  await expectShowButton(page, "Show new password confirmation", "newPasswordConfirmation");

  const field = page.locator("#newPassword");
  await field.fill("a-new-passphrase");
  const status = statusOf(page, "newPassword");
  await expect(status).toHaveText("");

  // Keyboard toggle: Enter and Space toggle the field and keep focus on the button.
  const show = page.getByRole("button", { name: "Show new password", exact: true });
  await show.focus();
  await page.keyboard.press("Enter");
  await expect(field).toHaveAttribute("type", "text");
  const hide = page.getByRole("button", { name: "Hide new password", exact: true });
  await expect(hide).toHaveText("Hide");
  await expect(status).toHaveText("Shown");
  await expect(hide).toBeFocused();
  await expect(field).toHaveValue("a-new-passphrase");

  await page.keyboard.press("Space");
  await expect(field).toHaveAttribute("type", "password");
  await expect(show).toHaveText("Show");
  await expect(status).toHaveText("Hidden");
  await expect(show).toBeFocused();
  // The other fields' buttons are untouched.
  await expect(page.locator("#currentPassword")).toHaveAttribute("type", "password");
  await expect(statusOf(page, "currentPassword")).toHaveText("");

  // Pointer press keeps focus, caret, and selection in the field.
  await field.focus();
  await field.evaluate((input: HTMLInputElement) => input.setSelectionRange(2, 5));
  await show.click();
  await expect(field).toHaveAttribute("type", "text");
  await expect(field).toBeFocused();
  expect(await field.evaluate((input: HTMLInputElement) => [input.selectionStart, input.selectionEnd])).toEqual([2, 5]);
  await hide.click();
  await expect(field).toHaveAttribute("type", "password");
  await expect(field).toBeFocused();
  expect(await field.evaluate((input: HTMLInputElement) => [input.selectionStart, input.selectionEnd])).toEqual([2, 5]);

  // The browser bringing the page back puts a shown field back to dots.
  await show.click();
  await expect(field).toHaveAttribute("type", "text");
  // The suite's Chromium runs without the back/forward cache, so the persisted pageshow a page
  // restored from it fires is dispatched here.
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  await expect(field).toHaveAttribute("type", "password");
  await expect(show).toHaveText("Show");
  await expect(status).toHaveText("Hidden");

  // Sending the form puts every shown field back to dots before the page leaves.
  const fields = ["currentPassword", "newPassword", "newPasswordConfirmation"];
  for (const id of fields) {
    await page.locator(`#${id}`).fill("not-the-password");
  }
  for (const name of ["Show current password", "Show new password", "Show new password confirmation"]) {
    await page.getByRole("button", { name, exact: true }).click();
  }
  for (const id of fields) {
    await expect(page.locator(`#${id}`)).toHaveAttribute("type", "text");
  }

  // The submission is held at the network, so the page it leaves is still there to read; it is
  // then dropped, so nothing is changed.
  let release!: () => void;
  const held = new Promise<void>((resolve) => (release = resolve));
  await page.route(`${env.adminUrl}/account/change-password`, async (route) => {
    if (route.request().method() !== "POST") {
      return route.continue();
    }
    await held;
    return route.abort();
  });
  const sent = page.waitForRequest((request) => request.method() === "POST" && request.url() === `${env.adminUrl}/account/change-password`);
  // Playwright reads no page while its navigation is held, so the page reports its own fields.
  const asSent = await watchPasswordFieldsAsSent(page, fields);
  try {
    // The click does not wait for the navigation it starts, which the route holds until release.
    await page.getByRole("button", { name: "Change password" }).click({ noWaitAfter: true });
    await sent;
    expect(await asSent.state).toEqual({
      currentPassword: { type: "password", buttonText: "Show", buttonName: "Show current password" },
      newPassword: { type: "password", buttonText: "Show", buttonName: "Show new password" },
      newPasswordConfirmation: { type: "password", buttonText: "Show", buttonName: "Show new password confirmation" },
    });
    const dropped = page.waitForEvent("requestfailed");
    release();
    await dropped;
  } finally {
    // A failed assertion still lets the held request go.
    release();
  }
  await own.context.close();
});
