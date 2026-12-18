namespace StangaNetLib.Cryptography.Abstractions;

/// <summary>Messages for APIs deprecated in StangaNetLib.Cryptography.</summary>
internal static class ObsoleteMessages
{
    /// <summary>String-key overloads of <see cref="IEncryptionService"/> (deprecated in 2.1.0).</summary>
    public const string StringKey =
        "Deprecated since 2.1.0: the key is derived with a single unsalted SHA-256, which is weak for passwords. "
        + "Use Encrypt(byte[], byte[]) with a random 32-byte key, or IAtRestEncryptionService with a passphrase.";
}
