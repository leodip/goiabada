import { clientUrl, readClientSecret } from "../../../lib/admin-console";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

test("Copy puts the secret on the clipboard", async ({ page, context, clients, browserName }) => {
  const client = await clients.create();
  const secret = await readClientSecret(page, client.id);
  await page.reload();
  // Only Chromium lets the test read back the clipboard without a paste prompt.
  if (browserName === "chromium") {
    await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: env.adminUrl });
  }
  // Hold the secret response until the browser has received the clipboard write.
  // A write started from the fetch callback would lose the original user gesture.
  let release = () => {};
  const ready = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/authentication/secret*", async route => {
    await ready;
    await route.continue();
  });
  await page.evaluate(() => {
    const write = navigator.clipboard.write.bind(navigator.clipboard);
    navigator.clipboard.write = items => {
      document.documentElement.dataset.copyStarted = "yes";
      return write(items);
    };
  });
  try {
    await page.getByRole("button", { name: "Copy", exact: true }).click();
    await expect(page.locator("html")).toHaveAttribute("data-copy-started", "yes");
  } finally {
    release();
  }
  await expect(page.getByRole("button", { name: "Copied", exact: true })).toBeVisible();
  if (browserName === "chromium") {
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(secret);
  }
  await expect(page.locator("#clientSecret")).toHaveValue("");
});

test("a refused clipboard write leaves the secret available for manual copy", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "authentication"));
  await page.evaluate(() => {
    const deny = async () => { throw new Error("Clipboard unavailable"); };
    navigator.clipboard.write = deny;
    navigator.clipboard.writeText = deny;
  });
  let reads = 0;
  page.on("request", request => {
    if (new URL(request.url()).pathname.endsWith("/authentication/secret")) reads++;
  });
  await page.getByRole("button", { name: "Copy", exact: true }).click();
  await expect(page.locator("#secret-copied")).toContainText("Couldn't copy");
  const field = page.locator("#clientSecret");
  await expect(field).toHaveAttribute("type", "password");
  await page.getByRole("button", { name: "Show client secret", exact: true }).click();
  await expect(field).toHaveAttribute("type", "text");
  await expect(field).not.toHaveValue("");
  expect(reads).toBe(1);
  await expect(field).not.toHaveAttribute("name", "clientSecret");
});
