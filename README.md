# StangaNetLib.Cryptography

[![.NET CI](https://github.com/StangaNet/StangaNetLib.Cryptography/actions/workflows/main.yml/badge.svg)](https://github.com/StangaNet/StangaNetLib.Cryptography/actions/workflows/main.yml)
![NuGet](https://img.shields.io/badge/nuget-2.1.0-blue)
![.NET](https://img.shields.io/badge/.NET-10.0%20%7C%2011.0-512BD4)

Hashing, HMAC, key derivation (PBKDF2/HKDF), AES-GCM encryption, at-rest blob/stream envelopes (AES-GCM + PBKDF2/HKDF), RSA digital signatures, and secure token generation. Failures surface as `Result` / `Result<T>` from [`StangaNetLib.Core`](https://github.com/StangaNet/StangaNetLib.Core).

## Installation

The package is hosted on **GitHub Packages** (pulls Core from the same feed).

```xml
<!-- NuGet.config — source key must match your packageSourceCredentials -->
<configuration>
  <packageSources>
    <add key="StangaNet" value="https://nuget.pkg.github.com/StangaNet/index.json" />
  </packageSources>
</configuration>
```

```xml
<!-- .csproj -->
<PackageReference Include="StangaNetLib.Cryptography" Version="2.1.0" />
```

## Supported frameworks

| Package version | Target frameworks | Status |
|---|---|---|
| 2.x | `net10.0`, `net11.0` | Active |
| 1.x (last: 1.1.1) | `net8.0`, `net9.0`, `net10.0` | Deprecated — no further updates, including security fixes |

.NET 8 and .NET 9 reached end of support on November 10, 2026. Projects that still target them can keep using `StangaNetLib.Cryptography` 1.1.1; every new release targets .NET 10 and .NET 11 only.

See [CHANGELOG.md](./CHANGELOG.md) for release history.

## How it's built

The 1.x line of this library was written by hand. From 2.0.0, it is developed together with several AI models (cloud-hosted and locally-run), and every change is reviewed by the maintainer before a release.

The 2.x line is an experimental environment: Semantic Versioning is respected, but the library is not guaranteed for critical production use. See [AI in StangaNet development](https://github.com/StangaNet/.github/blob/main/AI.md).

## Core Components

| Namespace | Components | Purpose |
|---|---|---|
| `StangaNetLib.Cryptography.Abstractions` | `IHashService`, `IHmacService`, `IKeyDerivationService`, `IDigitalSignatureService`, `IEncryptionService`, `IAtRestEncryptionService`, `ISecureTokenService` | Public contracts |
| `StangaNetLib.Cryptography.Models` | `CryptoHashAlgorithm`, `KeyDerivationResult`, `RsaKeyPair`, `AtRestKdf` | Shared models |
| `StangaNetLib.Cryptography.Helpers` | `FileEnvelope` | Encrypted file helpers |
| `StangaNetLib.Cryptography.Settings` | `CryptographySettings` | PBKDF2 defaults |
| `StangaNetLib.Cryptography.Extensions` | `AddStangaNetLibCryptography` | DI |

## Quick Start

```csharp
builder.Services.AddStangaNetLibCryptography(builder.Configuration);

public class MyService(IHashService hash, IEncryptionService enc, ISecureTokenService tokens)
{
    public void Demo()
    {
        var digest = hash.ComputeHash("hello world");
        var cipher = enc.Encrypt("secret", "passphrase");
        var token = tokens.GenerateToken();
    }
}
```

Optional `appsettings.json` (defaults shown):

```json
{
  "CryptographySettings": {
    "Pbkdf2Iterations": 600000,
    "DefaultSaltLengthBytes": 16,
    "DefaultKeyLengthBytes": 32
  }
}
```

## Cryptographic choices

Inventory of the primitives and parameters this library uses, for audits and future migrations.

| Purpose | Algorithm and parameters | Notes |
|---|---|---|
| Symmetric encryption (`IEncryptionService`) | AES-GCM, random 96-bit nonce, 128-bit tag | Use 256-bit keys. Encrypting with 128/192-bit keys is deprecated since 2.1.0 (warning logged) and will be rejected in 3.0.0; decryption keeps accepting them. |
| At-rest envelopes (`IAtRestEncryptionService`) | AES-256-GCM in the versioned `SNEN` envelope | The header carries a format version and a KDF identifier, so new KDFs or ciphers can be added without breaking existing data. |
| Passphrase key derivation | PBKDF2-HMAC-SHA256, 600,000 iterations by default (minimum 100,000), 16-byte random salt | Configurable via `CryptographySettings`. |
| High-entropy key derivation | HKDF-SHA256 | For secrets that are already random (not passwords). |
| Hashing (`IHashService`) | SHA-256 / SHA-384 / SHA-512, SHA3-256 / SHA3-384 / SHA3-512 | SHA-3 needs OS support; check availability before relying on it in portable code. |
| Message authentication (`IHmacService`) | HMAC with SHA-256 / SHA-384 / SHA-512 or SHA3-256 / SHA3-384 / SHA3-512 | Constant-time verification; SHA-3 variants need OS support. |
| Digital signatures (`IDigitalSignatureService`) | RSA, minimum 2048 bits, PSS (default) or PKCS#1 v1.5 | Quantum-vulnerable like every RSA/ECC scheme. Post-quantum signatures (ML-DSA) are not offered yet; see below. |
| Tokens (`ISecureTokenService`) | `RandomNumberGenerator`, 32 bytes by default | |

**Deprecated:** the string-key overloads `IEncryptionService.Encrypt(string, string)` / `Decrypt(string, string)` derive the AES key with a single unsalted SHA-256, which is fast to brute-force when the key string is a password. They are `[Obsolete]` since 2.1.0 and remain only so existing ciphertexts can be read and re-encrypted: use a random 32-byte key or `IAtRestEncryptionService` with a passphrase instead.

**Post-quantum outlook:** symmetric primitives (AES-256, SHA-256 and up) keep an adequate margin against known quantum attacks. RSA signatures do not, but signatures are not exposed to "harvest now, decrypt later": the risk is forgery after large quantum computers exist. ML-DSA will be added when a consumer needs long-lived signatures or JWTs move to asymmetric signing, provided the target platforms support .NET's `MLDsa`.

## Project Structure

```
StangaNetLib.Cryptography/
├── assets/
│   └── package-icon.png
├── build/
│   └── StangaNetLib.Cryptography.props
├── src/
│   └── StangaNetLib.Cryptography/
└── tests/
    └── StangaNetLib.Cryptography.Tests/
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
