import { choose, expectFieldRefusal, userUrl } from "../../../lib/admin-console";
import { expect, test } from "../../../lib/fixtures";
import { userTokens } from "../../../lib/oauth";
import { passwordGrantClient } from "../../../lib/test-clients";
import { uniqueIdentifier } from "../../../lib/unique";

const saved = "Profile saved.";

function usernameFor(id: number) {
  // Letters, digits and underscores, 2 to 24 characters.
  return `e2e_${id}_${uniqueIdentifier("x").slice(-6)}`;
}

test("the profile is saved, shown again, and reaches the profile claims", async ({ page, request, clients, users }) => {
  const user = await users.create();
  const username = usernameFor(user.id);
  await page.goto(userUrl(user.id, "profile"));
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="givenName"]').fill("Mary");
  await page.locator('input[name="middleName"]').fill("Ann");
  await page.locator('input[name="familyName"]').fill("O'Brien-Smith");
  await page.locator('input[name="nickname"]').fill("mob");
  await page.locator('input[name="website"]').fill("https://mary.example.com");
  await page.locator('select[name="gender"]').selectOption("0");
  await page.locator('input[name="dateOfBirth"]').fill("1990-05-17");
  // The time zone and the language are searched for, each entry naming its zone or its tag.
  await choose(page, "zoneInfo", "Europe/Lisbon", /Europe\/Lisbon/);
  await choose(page, "locale", "pt-BR", /^pt-BR – /);
  await page.locator("#btnSave").click();
  await expect(page.getByText(saved)).toBeVisible();

  await page.reload();
  await expect(page.locator('input[name="username"]')).toHaveValue(username);
  await expect(page.locator('input[name="familyName"]')).toHaveValue("O'Brien-Smith");
  await expect(page.locator('select[name="gender"]')).toHaveValue("0");
  await expect(page.locator('input[name="dateOfBirth"]')).toHaveValue("1990-05-17");
  await expect(page.locator("#zoneInfo")).toHaveValue(/Europe\/Lisbon/);
  await expect(page.locator("#locale")).toHaveValue(/^pt-BR – /);
  // What the form posts: the hidden selects behind the two fields.
  await expect(page.locator('select[name="zoneInfo"]')).toHaveValue(/___Europe\/Lisbon$/);
  await expect(page.locator('select[name="locale"]')).toHaveValue("pt-BR");

  const { client, secret } = await passwordGrantClient(page, clients);
  const { id } = await userTokens(request, client.identifier, secret, user, "openid profile");
  expect(id).toMatchObject({
    preferred_username: username,
    given_name: "Mary",
    middle_name: "Ann",
    family_name: "O'Brien-Smith",
    name: "Mary Ann O'Brien-Smith",
    nickname: "mob",
    website: "https://mary.example.com",
    gender: "female",
    birthdate: "1990-05-17",
    zoneinfo: "Europe/Lisbon",
    locale: "pt-BR",
  });
  expect(typeof id.updated_at).toBe("number");
});

// An administrator sees and sets the user's Page language, the language Goiabada's own pages use
// for them, beside Language and region; the page stays in the administrator's language (#631).
test("the page language is set, shown again after a reload, and set back to Automatic", async ({ page, users }) => {
  const user = await users.create();
  await page.goto(userUrl(user.id, "profile"));
  const pageLanguage = page.getByLabel("Page language", { exact: true });
  await expect(pageLanguage).toHaveValue("");
  await expect(pageLanguage.locator("option").first()).toHaveText("Automatic");
  await expect(pageLanguage.locator('option[value="pt-BR"]')).toHaveText("pt-BR – português (Brasil) (Portuguese (Brazil))");
  await expect(page.getByText("The language of the console, of the sign-in pages once the user has entered their password, and of the emails sent to the user. Automatic uses the language the client or the browser asks for, and the language and region for emails.", { exact: true })).toBeVisible();
  await pageLanguage.selectOption("pt-BR");
  await page.locator("#btnSave").click();
  await expect(page.getByText(saved)).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "en");

  await page.reload();
  await expect(pageLanguage).toHaveValue("pt-BR");
  // Language and region is a separate field, left as it was.
  await expect(page.locator('select[name="locale"]')).toHaveValue("");

  await pageLanguage.selectOption("");
  await page.locator("#btnSave").click();
  await expect(page.getByText(saved)).toBeVisible();
  await page.reload();
  await expect(pageLanguage).toHaveValue("");
});

test('the username "1abc" is refused, and the form keeps it', async ({ page, users }) => {
  const user = await users.create();
  await page.goto(userUrl(user.id, "profile"));
  await page.locator('input[name="username"]').fill("1abc");
  await page.locator("#btnSave").click();
  await expectFieldRefusal(page, "username", /^Usernames must start with a letter/);
  await expect(page.locator('input[name="username"]')).toHaveValue("1abc");
  await page.goto(userUrl(user.id, "profile"));
  await expect(page.locator('input[name="username"]')).not.toHaveValue("1abc");
});

test("a refused date of birth over a stored one is kept as typed, and the stored one stays", async ({ page, users }) => {
  const user = await users.create();
  const dateOfBirth = page.locator('input[name="dateOfBirth"]');
  await page.goto(userUrl(user.id, "profile"));
  await dateOfBirth.fill("1990-05-17");
  await page.locator("#btnSave").click();
  await expect(page.getByText(saved)).toBeVisible();

  await dateOfBirth.fill("17/05/1991");
  await page.locator("#btnSave").click();
  await expectFieldRefusal(page, "dateOfBirth", "The date of birth is invalid. Please use the format YYYY-MM-DD.");
  // What was typed, not the stored date beside a refusal of it.
  await expect(dateOfBirth).toHaveValue("17/05/1991");
  await page.goto(userUrl(user.id, "profile"));
  await expect(dateOfBirth).toHaveValue("1990-05-17");
});
