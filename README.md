# kboot-validation

Part of [**KBoot**](https://github.com/kense-labs/kboot) — the full-stack DDD web framework for the [K programming language](https://github.com/kense-labs/klang) (inspired by Laravel for Rust).

## Overview

- **Module**: `kboot_validation` (`kboot_validation.k`)
- **Description**: Compile-time typed struct validation (`@Required`, `@MinLen`, `@MaxLen`, `@Range`, `@Email`, `@Slug`, `@OneOf`, hardened SSRF `@PublicUrl`, `@Sensitive` log redaction), tri-state `Patch<T>`, and RFC 422 JSON error bags.

## Development & Testing

This repository is mounted as a Git submodule at `packages/kboot-validation` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-validation
k test --locked
```

## License

MIT © Kense Labs
