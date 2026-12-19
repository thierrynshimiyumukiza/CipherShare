import type { NextConfig } from 'next';

const dev = process.env.NODE_ENV === 'development';
const apiUrl = process.env.API_URL ?? 'http://localhost:4000';

// Next.js needs inline scripts to start a page, and development also needs eval and a web socket.
const policy = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline'${dev ? " 'unsafe-eval'" : ''}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  `connect-src 'self'${dev ? ' ws:' : ''}`,
  "worker-src 'self' blob:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

const config: NextConfig = {
  poweredByHeader: false,
  // The browser talks to one site only, so SameSite=Strict cookies always work (R-11).
  rewrites: async () => [{ source: '/api/:path*', destination: `${apiUrl}/api/:path*` }],
  // Rotating the system keys can take longer than the default 30 seconds.
  experimental: { proxyTimeout: 300_000 },
  headers: async () => [
    {
      source: '/:path*',
      headers: [
        { key: 'Content-Security-Policy', value: policy },
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'Referrer-Policy', value: 'same-origin' },
        { key: 'Strict-Transport-Security', value: 'max-age=31536000' },
      ],
    },
  ],
};

export default config;
