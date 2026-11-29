// Registration is a global setting, so this check runs in the serial system project and restores it,
// for every row of the table in lib/translations.ts: the walk in lib/translations-walk.ts.
import { translations } from "../../lib/translations";
import { walkRegistrationIn } from "../../lib/translations-walk";

for (const translation of translations) walkRegistrationIn(translation);
