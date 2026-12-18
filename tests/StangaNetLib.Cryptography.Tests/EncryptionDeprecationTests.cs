using System.Reflection;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using StangaNetLib.Cryptography.Abstractions;
using StangaNetLib.Cryptography.Extensions;
using StangaNetLib.Cryptography.Implementations;

namespace StangaNetLib.Cryptography.Tests;

/// <summary>
/// 2.1.0 deprecations: string-key overloads are obsolete, and encrypting with keys shorter than
/// 256 bits logs a warning (decryption stays silent so existing data can be migrated).
/// </summary>
public sealed class EncryptionDeprecationTests
{
    private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("payload");

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    public void Encrypt_ShortKey_StillWorks_AndLogsWarningOncePerInstance(int keyLength)
    {
        var logger = new CapturingLogger();
        var sut = new AesGcmEncryptionService(logger);
        var key = new byte[keyLength];

        sut.Encrypt(Plaintext, key).IsSuccess.Should().BeTrue();
        sut.Encrypt(Plaintext, key).IsSuccess.Should().BeTrue();

        logger.Entries.Should().ContainSingle();
        logger.Entries[0].Level.Should().Be(LogLevel.Warning);
        logger.Entries[0].Message.Should().Contain($"{keyLength * 8}-bit").And.Contain("3.0.0");
    }

    [Fact]
    public void Encrypt_256BitKey_DoesNotLog()
    {
        var logger = new CapturingLogger();

        new AesGcmEncryptionService(logger).Encrypt(Plaintext, new byte[32]).IsSuccess.Should().BeTrue();

        logger.Entries.Should().BeEmpty();
    }

    [Fact]
    public void Decrypt_ShortKey_StillWorks_AndDoesNotLog()
    {
        var key = new byte[16];
        var ciphertext = new AesGcmEncryptionService().Encrypt(Plaintext, key).Value!;
        var logger = new CapturingLogger();

        var result = new AesGcmEncryptionService(logger).Decrypt(ciphertext, key);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().Equal(Plaintext);
        logger.Entries.Should().BeEmpty();
    }

    [Theory]
    [InlineData(nameof(IEncryptionService.Encrypt))]
    [InlineData(nameof(IEncryptionService.Decrypt))]
    public void StringKeyOverloads_AreObsolete_ByteKeyOverloadsAreNot(string methodName)
    {
        var stringOverload = typeof(IEncryptionService).GetMethod(methodName, [typeof(string), typeof(string)])!;
        var byteOverload = typeof(IEncryptionService).GetMethod(methodName, [typeof(byte[]), typeof(byte[])])!;

        stringOverload.GetCustomAttribute<ObsoleteAttribute>().Should().NotBeNull();
        stringOverload.GetCustomAttribute<ObsoleteAttribute>()!.Message.Should().Contain("IAtRestEncryptionService");
        byteOverload.GetCustomAttribute<ObsoleteAttribute>().Should().BeNull();
    }

    [Fact]
    public void StringKeyOverloads_StillRoundTrip_ForMigration()
    {
        IEncryptionService sut = new AesGcmEncryptionService();

#pragma warning disable CS0618 // Deprecated API exercised on purpose: existing ciphertexts must stay readable.
        var encrypted = sut.Encrypt("legacy", "legacy-key");
        var decrypted = sut.Decrypt(encrypted.Value!, "legacy-key");
#pragma warning restore CS0618

        decrypted.Value.Should().Be("legacy");
    }

    [Fact]
    public void DependencyInjection_ResolvesWithoutLoggingRegistered()
    {
        var services = new ServiceCollection();
        services.AddStangaNetLibCryptography();
        using var provider = services.BuildServiceProvider();

        var sut = provider.GetRequiredService<IEncryptionService>();

        sut.Encrypt(Plaintext, new byte[16]).IsSuccess.Should().BeTrue();
    }

    private sealed class CapturingLogger : ILogger<AesGcmEncryptionService>
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Entries.Add((logLevel, formatter(state, exception)));
    }
}
