# Changelog

All notable changes to **StangaNetLib.Cryptography** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


## [2.1.0] - 2026-12-18

### Deprecated
- `IEncryptionService.Encrypt(string, string)` and `Decrypt(string, string)` are `[Obsolete]`: the key is derived with a single unsalted SHA-256, which is fast to brute-force when the key string is a password. They keep working so existing ciphertexts can be read and re-encrypted; use `Encrypt(byte[], byte[])` with a random 32-byte key, or `IAtRestEncryptionService` with a passphrase.
- Encrypting with 128- or 192-bit AES keys logs a one-time warning per service instance and will be rejected in 3.0.0. Decryption keeps accepting them.

### Added
- README section "Cryptographic choices": algorithms, parameters, deprecations, and post-quantum outlook.
- Dependency on `Microsoft.Extensions.Logging.Abstractions` 10.0.16 (the logger is optional; nothing needs to be registered).

## [2.0.0] - 2026-12-18

### Removed
- **Breaking:** drop the `net8.0` and `net9.0` target frameworks — .NET 8 and .NET 9 reached end of support on 2026-11-10. Projects on .NET 8/9 can keep using 1.1.1; the 1.x line is deprecated and receives no further updates.

### Changed
- Target `net10.0` and `net11.0`; build with .NET SDK 11. No public API changes.
- Update dependencies: `Microsoft.Extensions.Configuration.Abstractions` 8.0.0 → 10.0.16, `Microsoft.Extensions.DependencyInjection.Abstractions` 8.0.2 → 10.0.16, `Microsoft.Extensions.Options` 8.0.2 → 10.0.16, `Microsoft.Extensions.Options.ConfigurationExtensions` 8.0.0 → 10.0.16, `Microsoft.Extensions.Options.DataAnnotations` 8.0.0 → 10.0.16, `StangaNetLib.Core` 1.0.1 → 2.0.0.
- Update test dependencies.

## [1.1.1] - 2026-12-18

### Changed
- Update dependencies: `StangaNetLib.Core` 1.0.0 → 1.0.1.
- Update test dependencies and align repository tooling (EditorConfig, .gitattributes, .gitignore, Directory.Build.props).

## [1.1.0] - 2026-10-23

### Added
- `IAtRestEncryptionService` — AES-256-GCM at-rest encryption for blobs and chunked streams with a versioned `SNEN` envelope embedding KDF id, salt, and PBKDF2 iterations.
- PBKDF2 (passphrase) and HKDF (raw IKM) key derivation paths for at-rest envelopes.
- `FileEnvelope.WriteAsync` / `ReadAsync` helpers for portable encrypted files.
- DI registration of `IAtRestEncryptionService` via `AddStangaNetLibCryptography`.

## [1.0.1] - 2026-10-23

### Changed
- Add `net10.0` target framework alongside `net8.0` and `net9.0`.
- Require .NET SDK 10 (global.json) to multi-target `net8.0` / `net9.0` / `net10.0`; opt in Microsoft.Testing.Platform as the `dotnet test` runner.

## [1.0.0] - 2026-10-18

### Added
- `IHashService` — SHA-2 / SHA-3 digests (hex and Base64) with constant-time verify.
- `IHmacService` — HMAC-SHA sign/verify returning `Result<T>` from Core.
- `IKeyDerivationService` — PBKDF2 / HKDF and salt generation (`CryptographySettings`).
- `IDigitalSignatureService` — RSA key pair generation, PKCS#1 v1.5 sign/verify.
- `IEncryptionService` — AES-GCM authenticated encrypt/decrypt (nonce || ciphertext || tag).
- `ISecureTokenService` — URL-safe tokens, hex tokens, numeric OTP, secure GUID.
- DI registration (`AddStangaNetLibCryptography`) with options validation.
- Dual targeting `net8.0` / `net9.0`, XML docs, symbols (`snupkg`), package icon, and MSBuild consumer metadata stamp.
- Depends on `StangaNetLib.Core` 1.0.0; Microsoft.Extensions.* pinned to 8.x.
- CI via shared StangaNet reusable workflow (push / PR / manual; publish outside PRs).

[Unreleased]: https://github.com/StangaNet/StangaNetLib.Cryptography/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/StangaNet/StangaNetLib.Cryptography/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/StangaNet/StangaNetLib.Cryptography/compare/v1.1.1...v2.0.0
[1.1.1]: https://github.com/StangaNet/StangaNetLib.Cryptography/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/StangaNet/StangaNetLib.Cryptography/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/StangaNet/StangaNetLib.Cryptography/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/StangaNet/StangaNetLib.Cryptography/releases/tag/v1.0.0
