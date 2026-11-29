// Where a page's direction puts one box after another along a line. A page read left to right lays
// a line out from its left, one read right to left from its right, so a check that one box stands
// after another, as the brand editor's preview stands after its form, names the side the page's
// direction gives it, never a fixed one: Arabic is read right to left (#667).
import { expect } from "@playwright/test";

export type Direction = "ltr" | "rtl";

// A box as boundingBox answers it, in CSS pixels from the window's left.
type Box = { x: number; width: number };

// Holds box to stand wholly after other along a line of a page read in dir: at or past other's right
// edge on a page read left to right, at or before its left edge on one read right to left.
export function expectAfter(box: Box, other: Box, dir: Direction, message: string) {
  if (dir === "rtl") expect(box.x + box.width, message).toBeLessThanOrEqual(other.x);
  else expect(box.x, message).toBeGreaterThanOrEqual(other.x + other.width);
}
