#!/usr/bin/env node
/**
 * FunctionFly Vault decrypt helper for GitHub Actions.
 *
 * Decrypts a zero-knowledge secret payload fetched by vault-action using
 * the exact wire format produced by web/dashboard/src/utils/vault-crypto.ts
 * and the Go/JS/Python SDK crypto modules:
 *
 *   - Key derivation : PBKDF2-SHA256, base64 salt (16 bytes)
 *   - Encryption     : AES-256-GCM, base64 IV (12 bytes)
 *   - Ciphertext     : base64(ciphertext ‖ 16-byte auth tag) inline
 *   - key_version    : 1 = 100_000 PBKDF2 iterations (legacy),
 *                      2 = 600_000 iterations (current)
 *
 * The payload may be either the bare `encrypted_data` envelope or the
 * whole vault API response, which nests the envelope under
 * `encrypted_data`.
 *
 * Usage (inside a workflow step):
 *
 *   export FUNCFLY_VAULT_PASSPHRASE="${{ secrets.VAULT_PASSPHRASE }}"
 *   printf '%s' "$PAYLOAD" | node decrypt.mjs          # reads the payload on stdin
 *   node decrypt.mjs --quiet                          # suppresses warnings
 *
 * The payload is read from STDIN rather than passed as an argument so it
 * never appears in the runner's process table. The argument form is still
 * accepted for backwards compatibility, but the stdin form is preferred.
 *
 * The plaintext is written to stdout WITHOUT a trailing newline, so a
 * caller that embeds it in $GITHUB_ENV does not add a spurious newline to
 * the secret.
 *
 * Exit codes:
 *   0  success
 *   1  usage error / missing inputs
 *   2  unsupported key version
 *   3  decryption failed (wrong passphrase or tampered payload)
 */

import { pbkdf2, webcrypto } from "node:crypto";
import { promisify } from "node:util";

const pbkdf2Async = promisify(pbkdf2);

const PBKDF2_ITERATIONS_V1 = 100_000;
const PBKDF2_ITERATIONS_V2 = 600_000;
const IV_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;
const KEY_LENGTH_BYTES = 32;

function fail(message, code) {
  process.stderr.write(`::error::${message}\n`);
  process.exit(code);
}

function warn(message) {
  process.stderr.write(`::warning::${message}\n`);
}

/** Decode a base64 string into a Buffer, rejecting empty input. */
function b64d(value, what) {
  if (!value || value.length === 0) {
    fail(`${what} is missing from the payload`, 1);
  }
  return Buffer.from(value, "base64");
}

/** Read the whole of stdin as UTF-8. */
async function readStdin() {
  if (process.stdin.isTTY) {
    return "";
  }
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf-8");
}

/**
 * Unwrap the encrypted envelope. The vault API nests it under
 * `encrypted_data`; a bare envelope is accepted too.
 */
function unwrapEnvelope(parsed) {
  if (
    parsed &&
    typeof parsed === "object" &&
    !Array.isArray(parsed) &&
    parsed.encrypted_data &&
    typeof parsed.encrypted_data === "object" &&
    !Array.isArray(parsed.encrypted_data)
  ) {
    return parsed.encrypted_data;
  }
  return parsed;
}

/**
 * Parse the payload text: a raw JSON object, a whole vault API
 * response, or an env-var style `NAME={...}` assignment produced when
 * written into $GITHUB_ENV.
 */
function parsePayload(raw) {
  let text = raw.trim();
  const eq = text.indexOf("=");
  if (eq > 0 && text.slice(0, eq).match(/^[A-Z_][A-Z0-9_]*$/i)) {
    text = text.slice(eq + 1).trim();
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    fail(`payload is not valid JSON: ${err.message}`, 1);
  }

  const envelope = unwrapEnvelope(parsed);
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    fail("payload does not contain an encrypted envelope", 1);
  }
  return envelope;
}

async function main() {
  const args = process.argv.slice(2);
  const quiet = args.includes("--quiet");
  const positional = args.filter((a) => a !== "--quiet");

  const payloadArg = positional[0] ?? (await readStdin());
  const passphrase = process.env.FUNCFLY_VAULT_PASSPHRASE;

  if (!payloadArg || payloadArg.trim().length === 0) {
    fail(
      "usage: printf '%s' '<encrypted-payload-json>' | node decrypt.mjs [--quiet]",
      1,
    );
  }
  if (!passphrase) {
    fail(
      "FUNCFLY_VAULT_PASSPHRASE env var is required (map it from a repo secret)",
      1,
    );
  }

  const payload = parsePayload(payloadArg);

  const ciphertextB64 = String(payload.ciphertext ?? "");
  const ivB64 = String(payload.iv ?? "");
  const saltB64 = String(payload.salt ?? "");
  const tagB64 = String(payload.tag ?? "");
  const keyVersion = Number(payload.key_version ?? 2);

  let iterations;
  if (keyVersion === 1) {
    iterations = PBKDF2_ITERATIONS_V1;
    if (!quiet) warn("decrypting legacy key_version=1 payload");
  } else if (keyVersion === 2) {
    iterations = PBKDF2_ITERATIONS_V2;
  } else {
    fail(`unsupported key_version ${keyVersion} (known: 1, 2)`, 2);
  }

  const iv = b64d(ivB64, "iv");
  if (iv.length !== IV_LENGTH_BYTES) {
    fail(`iv must be ${IV_LENGTH_BYTES} bytes, got ${iv.length}`, 1);
  }
  const salt = b64d(saltB64, "salt");

  // Normalize ciphertext: JS-native payloads carry the tag inline; Go-native
  // payloads ship it detached in `tag`.
  let sealed;
  if (tagB64 && tagB64.length > 0) {
    const ct = b64d(ciphertextB64, "ciphertext");
    const tag = Buffer.from(tagB64, "base64");
    if (tag.length !== AUTH_TAG_LENGTH_BYTES) {
      fail(
        `detached tag must be ${AUTH_TAG_LENGTH_BYTES} bytes, got ${tag.length}`,
        1,
      );
    }
    sealed = Buffer.concat([ct, tag]);
  } else {
    sealed = b64d(ciphertextB64, "ciphertext");
    if (sealed.length <= AUTH_TAG_LENGTH_BYTES) {
      fail("ciphertext too short to contain auth tag", 1);
    }
  }

  const key = await pbkdf2Async(
    passphrase,
    salt,
    iterations,
    KEY_LENGTH_BYTES,
    "sha256",
  );

  try {
    const cryptoKey = await webcrypto.subtle.importKey(
      "raw",
      key,
      { name: "AES-GCM" },
      false,
      ["decrypt"],
    );
    const plainBuffer = await webcrypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      cryptoKey,
      sealed,
    );
    // Plaintext goes to stdout ONLY; never log it. No trailing newline:
    // the caller embeds this value verbatim.
    process.stdout.write(Buffer.from(plainBuffer).toString("utf-8"));
  } catch (err) {
    fail(
      `decryption failed (wrong passphrase or tampered payload): ${err.message}`,
      3,
    );
  }
}

main().catch((err) => {
  fail(`unexpected error: ${err?.message ?? String(err)}`, 1);
});
