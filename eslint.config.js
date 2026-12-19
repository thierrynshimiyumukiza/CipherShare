import js from '@eslint/js';
import tseslint from 'typescript-eslint';

// Course rule: every algorithm is our own. Application source may not reach a
// built-in or third-party crypto implementation. Tests may, to cross-check us.
const message = 'Built-in crypto is banned in src/. Use @ciphershare/crypto.';
const bannedModules = [
  'crypto',
  'node:crypto',
  'crypto-js',
  'node-forge',
  'elliptic',
  'jose',
  'jsonwebtoken',
  'jsencrypt',
  'node-rsa',
  'bcrypt',
  'bcryptjs',
  'argon2',
  'otplib',
  'speakeasy',
  'tweetnacl',
];
const bannedPattern = `/^(${bannedModules.join('|')})$/`;

const syntaxBans = [
  { selector: "MemberExpression[property.name='subtle']", message },
  { selector: "MemberExpression[property.value='subtle']", message },
  { selector: "Property[key.name='subtle']", message },
  { selector: "MemberExpression[property.name='getBuiltinModule']", message },
  { selector: `ImportExpression[source.value=${bannedPattern}]`, message },
  {
    selector: `CallExpression[callee.name='require'][arguments.0.value=${bannedPattern}]`,
    message,
  },
];
const globalCryptoBan = {
  selector: "MemberExpression[object.name=/^(globalThis|window|self)$/][property.name='crypto']",
  message,
};

export default tseslint.config(
  { ignores: ['**/dist/**', '**/.next/**', '**/next-env.d.ts', '**/coverage/**'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/bench/**/*.mjs', 'scripts/**/*.mjs'],
    languageOptions: {
      globals: { console: 'readonly', performance: 'readonly', process: 'readonly' },
    },
  },
  {
    files: ['packages/*/src/**/*.{ts,tsx,js}', 'apps/*/{src,app,lib,components}/**/*.{ts,tsx,js}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          paths: bannedModules.map((name) => ({ name, message })),
          patterns: [{ group: ['@noble/*', '@peculiar/*', '@stablelib/*'], message }],
        },
      ],
      'no-restricted-globals': ['error', { name: 'crypto', message }],
      'no-restricted-syntax': ['error', ...syntaxBans, globalCryptoBan],
    },
  },
  {
    // The single exception: the platform's secure random generator (SRS 4.1).
    // crypto.subtle stays banned even here.
    files: ['packages/crypto/src/random.ts'],
    rules: {
      'no-restricted-globals': 'off',
      'no-restricted-syntax': ['error', ...syntaxBans],
    },
  },
);
