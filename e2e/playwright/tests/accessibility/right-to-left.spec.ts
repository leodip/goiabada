// Every page the translations walk visits, drawn right to left (#936 decision 10): in English, which
// lib/right-to-left.ts lays out right to left, since no built-in language is read right to left
// until Arabic (#667). Each page is held, at the smallest supported phone width in the light and the
// dark scheme, to the walk's fit check, so a page that overflows only right to left is found now.
// Chromium alone, as the translations walk; the components in every engine are
// right-to-left-components.spec.ts, and the registration pages right-to-left.system.ts.
import { test } from "../../lib/fixtures";
import { english } from "../../lib/translations";
import { walkPagesIn } from "../../lib/translations-walk";

test.describe("Right to left", () => walkPagesIn(english, "rtl"));
