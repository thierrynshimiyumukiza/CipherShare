import express, { type Express } from 'express';

/** Builds the app without listening, so tests can mount it on any port. */
export function createApp(): Express {
  const app = express();
  app.disable('x-powered-by');
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok' });
  });
  return app;
}
