# Changelog


## v0.2.0

[compare changes](https://github.com/NamesMT/sencrypt/compare/v0.1.11...v0.2.0)

### 🚀 Enhancements

- Add an opt-in v2 format bound to its record, with key rotation ([40d58c5](https://github.com/NamesMT/sencrypt/commit/40d58c5))

### 🔥 Performance

- Use native base64 decoding and Buffer encoding for v2 values ([5d512fe](https://github.com/NamesMT/sencrypt/commit/5d512fe))

### 📖 Documentation

- State that v2 needs the exact partition and id strings ([3c84c8a](https://github.com/NamesMT/sencrypt/commit/3c84c8a))
- Mark the v2 format as experimental ([81a9bee](https://github.com/NamesMT/sencrypt/commit/81a9bee))

### ❤️ Contributors

- NamesMT ([@NamesMT](https://github.com/NamesMT))

## v0.1.11

[compare changes](https://github.com/NamesMT/sencrypt/compare/v0.1.10...v0.1.11)

### 🩹 Fixes

- **deps:** Update pnpm to 12.30.1 ([2bb7e38](https://github.com/NamesMT/sencrypt/commit/2bb7e38))
- Wait a day before installing new dependency versions ([6e613cf](https://github.com/NamesMT/sencrypt/commit/6e613cf))
- Require the shash version that prevents lost salts ([3befed6](https://github.com/NamesMT/sencrypt/commit/3befed6))

### 📖 Documentation

- Add an atomic DynamoDB storage ([4c09d24](https://github.com/NamesMT/sencrypt/commit/4c09d24))
- Cover DynamoDB rollouts, retries and expiry ([e13a507](https://github.com/NamesMT/sencrypt/commit/e13a507))

### 🤖 CI

- Run release tools from the lockfile and pin actions ([5bf6c61](https://github.com/NamesMT/sencrypt/commit/5bf6c61))
- Pin the actions of the other workflows ([80e1cc4](https://github.com/NamesMT/sencrypt/commit/80e1cc4))

### ❤️ Contributors

- NamesMT ([@NamesMT](https://github.com/NamesMT))

## v0.1.10

[compare changes](https://github.com/NamesMT/sencrypt/compare/v0.1.9...v0.1.10)

### 🩹 Fixes

- Never create a salt when decrypting and report a missing one ([a8e76ec](https://github.com/NamesMT/sencrypt/commit/a8e76ec))
- Return a flash secret once and keep a newer value ([637453f](https://github.com/NamesMT/sencrypt/commit/637453f))
- Only accept shash versions that keep the same key derivation ([549e6c7](https://github.com/NamesMT/sencrypt/commit/549e6c7))

### 📖 Documentation

- Explain app salt checks, backups and storage shared by several processes ([3ffbf39](https://github.com/NamesMT/sencrypt/commit/3ffbf39))

### ✅ Tests

- Pin ciphertexts made by published versions ([181f685](https://github.com/NamesMT/sencrypt/commit/181f685))

### 🤖 CI

- Check npm provenance metadata and support guarded publish-only retries ([72bba27](https://github.com/NamesMT/sencrypt/commit/72bba27))
- Update Node actions and limit checkout credentials to read-only fetches ([8213f45](https://github.com/NamesMT/sencrypt/commit/8213f45))

### ❤️ Contributors

- NamesMT ([@NamesMT](https://github.com/NamesMT))
- Trung Dang ([@NamesMT](https://github.com/NamesMT))

## v0.1.9

[compare changes](https://github.com/NamesMT/sencrypt/compare/v0.1.8...v0.1.9)

### 🩹 Fixes

- **release:** Validate canonical versions and order prereleases with semver ([fa95338](https://github.com/NamesMT/sencrypt/commit/fa95338))
- **release:** Validate notes before pushing the commit and tag atomically ([c3bed03](https://github.com/NamesMT/sencrypt/commit/c3bed03))
- Build distribution files for clean npm and pnpm packs ([17e18db](https://github.com/NamesMT/sencrypt/commit/17e18db))
- Mark GitHub prereleases and publish them to npm next ([a578b9f](https://github.com/NamesMT/sencrypt/commit/a578b9f))

### 📖 Documentation

- Add the working-method, conciseness and user-docs rules ([54a3d58](https://github.com/NamesMT/sencrypt/commit/54a3d58))
- Drop the invented README conventions from AGENTS.md ([95d3077](https://github.com/NamesMT/sencrypt/commit/95d3077))
- Add the three-tier docs convention ([431781b](https://github.com/NamesMT/sencrypt/commit/431781b))
- **agent:** Canonical section names and order, and the method inline ([bdb0a58](https://github.com/NamesMT/sencrypt/commit/bdb0a58))
- **agents:** Bound code-comment length, not just its topic ([14c48ea](https://github.com/NamesMT/sencrypt/commit/14c48ea))
- Re-baseline agent docs onto canonical blocks ([53a0fc4](https://github.com/NamesMT/sencrypt/commit/53a0fc4))

### 🏡 Chore

- **devcontainer:** Migrate pnpm store mount to XDG ~/.local/share/pnpm ([60f8615](https://github.com/NamesMT/sencrypt/commit/60f8615))
- Upgrade TypeScript, Vitest and Vite and load source exports in the playground ([7d86f3b](https://github.com/NamesMT/sencrypt/commit/7d86f3b))

### ✅ Tests

- **release:** Distinguish invalid versions from non-increasing updates ([55f32a6](https://github.com/NamesMT/sencrypt/commit/55f32a6))

### ❤️ Contributors

- Trung Dang ([@NamesMT](https://github.com/NamesMT))
- Codex
- NamesMT ([@NamesMT](https://github.com/NamesMT))

## v0.1.8

[compare changes](https://github.com/NamesMT/sencrypt/compare/v0.1.7...v0.1.8)

### 📖 Documentation

- Add npm metadata and correct repository URL casing ([a94c5b1](https://github.com/NamesMT/sencrypt/commit/a94c5b1))

### 🏡 Chore

- **devcontainer:** Migrate from Alpine (musl) to Arch (glibc) image ([d7db863](https://github.com/NamesMT/sencrypt/commit/d7db863))
- **devcontainer:** Bootstrap pnpm via corepack when missing ([56c6eea](https://github.com/NamesMT/sencrypt/commit/56c6eea))

### 🤖 CI

- **release:** Dispatch releases by hand and add an AGENTS.md ([019bb96](https://github.com/NamesMT/sencrypt/commit/019bb96))

### ❤️ Contributors

- NamesMT ([@NamesMT](https://github.com/NamesMT))

## v0.1.7

[compare changes](https://github.com/namesmt/sencrypt/compare/v0.1.6...v0.1.7)

### 📦 Build

- ⚠️  Migrate to tsdown with native import maps ([0a07dbc](https://github.com/namesmt/sencrypt/commit/0a07dbc))

### 🤖 CI

- Bump node to 22 ([0c57a10](https://github.com/namesmt/sencrypt/commit/0c57a10))

#### ⚠️ Breaking Changes

- ⚠️  Migrate to tsdown with native import maps ([0a07dbc](https://github.com/namesmt/sencrypt/commit/0a07dbc))

### ❤️ Contributors

- NamesMT ([@NamesMT](https://github.com/NamesMT))

## v0.1.6

[compare changes](https://github.com/namesmt/sencrypt/compare/v0.1.5...v0.1.6)

### 🩹 Fixes

- Resolve typecheck failures against @namesmt/shash@0.3.5 ([9d37ad6](https://github.com/namesmt/sencrypt/commit/9d37ad6))
- Use relative paths (drop deprecated `baseUrl`) ([440635d](https://github.com/namesmt/sencrypt/commit/440635d))

### 💅 Refactors

- Strengthen internal types and avoid field/type shadowing ([913bc74](https://github.com/namesmt/sencrypt/commit/913bc74))

### 🏡 Chore

- Migrate to pnpm 12 ([c9a82da](https://github.com/namesmt/sencrypt/commit/c9a82da))

### 🤖 CI

- Use pnpm/action-setup for pnpm 12 ([fcb80f0](https://github.com/namesmt/sencrypt/commit/fcb80f0))

### ❤️ Contributors

- NamesMT ([@NamesMT](https://github.com/NamesMT))

## v0.1.5

[compare changes](https://github.com/namesmt/sencrypt/compare/v0.1.4...v0.1.5)

### 🏡 Chore

- Housekeeping ([e80ab27](https://github.com/namesmt/sencrypt/commit/e80ab27))

### ❤️ Contributors

- NamesMT ([@NamesMT](http://github.com/NamesMT))

## v0.1.4

[compare changes](https://github.com/namesmt/sencrypt/compare/v0.1.3...v0.1.4)

### 🚀 Enhancements

- ⚠️  Re-enabling the `getCiphertext` and `setCiphertext` for storage interface ([647a5a9](https://github.com/namesmt/sencrypt/commit/647a5a9))
- `encryptStore` and `decryptStored` ([ccb9b22](https://github.com/namesmt/sencrypt/commit/ccb9b22))
- `decryptStoredFlash` ([c354c96](https://github.com/namesmt/sencrypt/commit/c354c96))

### 📖 Documentation

- **README:** Update with new functions and interface ([211586c](https://github.com/namesmt/sencrypt/commit/211586c))

### ✅ Tests

- Add tests for new functions ([545cc0c](https://github.com/namesmt/sencrypt/commit/545cc0c))

#### ⚠️ Breaking Changes

- ⚠️  Re-enabling the `getCiphertext` and `setCiphertext` for storage interface ([647a5a9](https://github.com/namesmt/sencrypt/commit/647a5a9))

### ❤️ Contributors

- NamesMT ([@NamesMT](http://github.com/NamesMT))

## v0.1.3

[compare changes](https://github.com/namesmt/sencrypt/compare/v0.1.2...v0.1.3)

### 📖 Documentation

- Comment on types re-export ([db76de0](https://github.com/namesmt/sencrypt/commit/db76de0))

### 🌊 Types

- Missing Encrypter interface export ([211e03d](https://github.com/namesmt/sencrypt/commit/211e03d))

### ❤️ Contributors

- NamesMT ([@NamesMT](http://github.com/NamesMT))

## v0.1.2

[compare changes](https://github.com/namesmt/sencrypt/compare/v0.1.1...v0.1.2)

### 💅 Refactors

- Cleaning ([ea9820b](https://github.com/namesmt/sencrypt/commit/ea9820b))

### ❤️ Contributors

- NamesMT ([@NamesMT](http://github.com/NamesMT))

## v0.1.1


### 🏡 Chore

- Init ([49bbcdd](https://github.com/namesmt/sencrypt/commit/49bbcdd))

### ❤️ Contributors

- NamesMT ([@NamesMT](http://github.com/NamesMT))

