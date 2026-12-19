/** An error that is safe to show to the user. Everything else becomes a generic message (FR-15). */
export class AppError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

/** A stored record whose HMAC tag is wrong (FR-18). */
export class TamperError extends AppError {
  constructor(readonly table: string) {
    super(500, 'integrity', 'A stored record failed its integrity check, so it was not used.');
  }
}

export const notFound = () => new AppError(404, 'not_found', 'This link is invalid.');
export const badRequest = (message: string) => new AppError(400, 'bad_request', message);
