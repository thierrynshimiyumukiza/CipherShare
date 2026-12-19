/**
 * The platform's secure random generator: the only primitive we do not write ourselves (SRS 4.1).
 * ESLint allows the `crypto` global in this file only.
 */
export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  // getRandomValues refuses more than 65536 bytes per call.
  for (let at = 0; at < length; at += 65536) crypto.getRandomValues(out.subarray(at, at + 65536));
  return out;
}
