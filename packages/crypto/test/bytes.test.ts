import { describe, expect, it } from 'vitest';
import { concatBytes, constantTimeEqual, fromHex, fromUtf8, toHex, utf8 } from '../src/bytes.js';

describe('bytes', () => {
  it('round-trips hex and UTF-8', () => {
    expect(toHex(fromHex('00ff10aB'))).toBe('00ff10ab');
    expect(fromUtf8(utf8('héllo বাংলা 🔐'))).toBe('héllo বাংলা 🔐');
  });
  it('rejects malformed input', () => {
    expect(() => fromHex('abc')).toThrow();
    expect(() => fromHex('zz')).toThrow();
    expect(() => fromUtf8(Uint8Array.of(0xff))).toThrow();
  });
  it('concatenates and compares', () => {
    expect(toHex(concatBytes(fromHex('01'), fromHex(''), fromHex('0203')))).toBe('010203');
    expect(constantTimeEqual(fromHex('0102'), fromHex('0102'))).toBe(true);
    expect(constantTimeEqual(fromHex('0102'), fromHex('0103'))).toBe(false);
    expect(constantTimeEqual(fromHex('0102'), fromHex('01'))).toBe(false);
  });
});
