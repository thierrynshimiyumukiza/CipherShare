import { fromBase64 } from '@ciphershare/crypto';
import type { Request, Response } from 'express';
import { z } from 'zod';
import { AppError, badRequest } from './errors.js';
import type { Rows } from './tables.js';

/** Base64 that decodes to between `min` and `max` bytes. */
export const bytes = (min: number, max = min) =>
  z
    .string()
    .max(Math.ceil(max / 3) * 4)
    .transform((text, context) => {
      try {
        const out = fromBase64(text);
        if (out.length >= min && out.length <= max) return out;
      } catch {
        // reported below
      }
      context.addIssue({ code: 'custom', message: 'Invalid data' });
      return z.NEVER;
    });

/** Checks the body. Names the bad fields but never repeats their values. */
export function parse<S extends z.ZodType>(schema: S, value: unknown): z.output<S> {
  const result = schema.safeParse(value ?? {});
  if (result.success) return result.data;
  const fields = [...new Set(result.error.issues.map((i) => i.path.join('.') || 'request'))];
  throw badRequest(`Please check: ${fields.join(', ')}.`);
}

export const uuid = z.uuid();

/** Set by the session check. Reading it on an unprotected route is an error. */
export interface SessionContext {
  user: Rows['users'];
  session: Rows['sessions'];
  token: string;
}

export function sessionOf(res: Response): SessionContext {
  const context = res.locals.session as SessionContext | undefined;
  if (!context) throw new AppError(401, 'signed_out', 'Please log in.');
  return context;
}

export function readCookie(req: Request, name: string): string | undefined {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const at = part.indexOf('=');
    if (part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return undefined;
}
