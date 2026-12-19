import express, { type ErrorRequestHandler, type Express } from 'express';
import { admin } from './admin.js';
import { authentication } from './auth.js';
import { AppError } from './errors.js';
import { FileStore } from './files.js';
import { posts } from './posts.js';
import type { Services } from './services.js';
import { userKeys } from './user-keys.js';

const handleError: ErrorRequestHandler = (error, _req, res, next) => {
  if (res.headersSent) return next(error);
  if (error instanceof AppError) {
    res.status(error.status).json({ code: error.code, message: error.message });
    return;
  }
  if (error?.type === 'entity.too.large') {
    res.status(413).json({ code: 'too_large', message: 'The file is too large.' });
    return;
  }
  if (error?.type === 'entity.parse.failed') {
    res.status(400).json({ code: 'bad_request', message: 'The request could not be read.' });
    return;
  }
  // Database errors can contain row values, so only the kind of error is logged (NFR-07).
  console.error('Request failed:', error?.name ?? 'Error', error?.code ?? '');
  res.status(500).json({ code: 'server', message: 'Something went wrong. Please try again.' });
};

/** Builds the app without listening, so tests can use any port. */
export function createApp(s: Services): Express {
  const app = express();
  app.disable('x-powered-by');
  // The Next.js server on this machine forwards requests and names the real client address.
  app.set('trust proxy', 'loopback');
  const files = new FileStore(s.config.uploadDir);
  const auth = authentication(s);

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  const api = express.Router();
  api.use((_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.set('X-Content-Type-Options', 'nosniff');
    next();
  });
  api.use(auth.checkOrigin);
  api.use('/auth', auth.open);
  // Everything below needs a full login.
  api.use(auth.requireSession);
  api.use('/account', auth.account);
  api.use('/keys', userKeys(s, files));
  api.use('/admin', auth.requireAdmin, admin(s, files));
  api.use(posts(s, files));
  app.use('/api', api);

  app.use((_req, res) => {
    res.status(404).json({ code: 'not_found', message: 'Not found.' });
  });
  app.use(handleError);
  return app;
}
