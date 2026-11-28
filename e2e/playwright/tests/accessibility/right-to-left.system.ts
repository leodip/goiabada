// The registration and activation pages, drawn right to left as right-to-left.spec.ts draws the
// others (#936 decision 10). Registration is a global setting, so this walk runs in the serial system
// project and restores it.
import { test } from "../../lib/fixtures";
import { english } from "../../lib/translations";
import { walkRegistrationIn } from "../../lib/translations-walk";

test.describe("Right to left", () => walkRegistrationIn(english, "rtl"));
