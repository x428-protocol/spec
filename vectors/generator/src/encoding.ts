// encoding.ts — base64url, hex, and base58btc encoding utilities

const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** base64url encoding with no padding (RFC 4648 section 5) */
export function base64url(bytes: Uint8Array): string {
  let result = "";
  let bits = 0;
  let buffer = 0;

  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      result += BASE64URL_ALPHABET[(buffer >> bits) & 0x3f];
    }
  }

  if (bits > 0) {
    result += BASE64URL_ALPHABET[(buffer << (6 - bits)) & 0x3f];
  }

  return result;
}

/** Lowercase hex encoding */
export function hexEncode(bytes: Uint8Array): string {
  let result = "";
  for (const byte of bytes) {
    result += byte.toString(16).padStart(2, "0");
  }
  return result;
}

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** base58btc encoding (Bitcoin alphabet) */
export function base58btc(bytes: Uint8Array): string {
  // Count leading zeros
  let leadingZeros = 0;
  for (const byte of bytes) {
    if (byte === 0) leadingZeros++;
    else break;
  }

  // Convert to base58 using BigInt arithmetic
  let num = 0n;
  for (const byte of bytes) {
    num = num * 256n + BigInt(byte);
  }

  let result = "";
  while (num > 0n) {
    const remainder = num % 58n;
    num = num / 58n;
    result = BASE58_ALPHABET[Number(remainder)] + result;
  }

  // Prepend '1' for each leading zero byte
  return "1".repeat(leadingZeros) + result;
}
