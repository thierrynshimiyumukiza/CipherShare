# Decisions

Choices made while building CipherShare, with the reason for each. Newest sections are at the end.

## Scaffold

- **D-01 TypeScript 6.0, not 7.** `typescript-eslint` supports only TypeScript below 6.1, and the
  crypto ban depends on ESLint.
- **D-02 The crypto ban is an ESLint error in all application source.** It covers `node:crypto`,
  `crypto.subtle`, the `crypto` global and common crypto packages. The only exception is
  `packages/crypto/src/random.ts`, which may call `crypto.getRandomValues` (SRS 4.1). Tests may use
  `node:crypto`, only to cross-check our results.
- **D-03 The crypto package is compiled to `dist/`** and both apps import that build, so browser and
  server run the same code.
- **D-04 The apps are skeletons.** The server has `/health` and the web app has one page. Features
  belong to Phase 3 and later.
- **D-05 The credentials note is gitignored.** `EnvrironmentalVariablesSetupReference.txt` holds live
  credentials. The `.env.example` files hold placeholders, and there is no admin password variable.
