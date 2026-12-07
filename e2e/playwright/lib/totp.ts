// Time-based one-time passwords (RFC 6238) as an authenticator app computes them: HMAC-SHA1 over the
// 30-second step count, 6 digits, from the base32 secret the enrolment page shows.
import { createHmac } from "node:crypto";

function base32Decode(secret: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const char of secret.replace(/[\s=]/g, "").toUpperCase()) {
    const value = alphabet.indexOf(char);
    if (value < 0) throw new Error(`not base32: ${char}`);
    bits += value.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function totpForStep(secret: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = createHmac("sha1", base32Decode(secret)).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return code.toString().padStart(6, "0");
}

export function totp(secret: string, at = Date.now()): string {
  return totpForStep(secret, Math.floor(at / 1000 / 30));
}

// The last 30-second step a code was used in, per secret: Goiabada refuses a code from a step at or
// below one already consumed, so each code a test sends must come from a strictly later step.
const lastStep = new Map<string, number>();

// The seconds kept clear at each end of a 30-second step. The last ones can turn before the server
// checks a code (which would expire a previous-step code). The first ones would send the next step's
// code from a runner whose clock runs a little ahead of the server's, which the server refuses (#142).
const stepMargin = 5;

// Waits until the runner's clock is at least stepMargin seconds from either end of a step, and
// returns that step.
async function untilMidStep(): Promise<number> {
  for (;;) {
    const now = Date.now() / 1000;
    const intoStep = now % 30;
    if (intoStep >= stepMargin && intoStep <= 30 - stepMargin) return Math.floor(now / 30);
    const wait = intoStep < stepMargin ? stepMargin - intoStep : 30 - intoStep + stepMargin;
    await new Promise((resolve) => setTimeout(resolve, (wait + 0.5) * 1000));
  }
}

// A code that will be accepted. The server accepts the previous step and the current one and no
// later step (src/authserver/internal/otp/verifier.go, #142), so this hands out the earliest
// accepted step this secret has not used: the previous step first, then the current one, avoiding
// a 30-second wait for a second code.
export async function freshTotp(secret: string): Promise<string> {
  for (;;) {
    const current = await untilMidStep();
    const step = Math.max(current - 1, (lastStep.get(secret) ?? -1) + 1);
    if (step <= current) {
      lastStep.set(secret, step);
      return totpForStep(secret, step);
    }
    // Every accepted step for this secret is spent: wait for the next step to begin.
    await new Promise((resolve) => setTimeout(resolve, (30 - ((Date.now() / 1000) % 30) + 0.5) * 1000));
  }
}
