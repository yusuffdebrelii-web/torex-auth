using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Mclauncher.Core.Account;

internal static partial class AccountCrypto
{
    public const int Pbkdf2Iterations = 210_000;
    public const int CodeMaxAttempts = 5;
    public const long CodeTtlMs = 10 * 60 * 1000;
    public const int MaxFailedLogins = 5;
    public const long LockMs = 15 * 60 * 1000;
    public const long SessionTtlMs = 30L * 24 * 60 * 60 * 1000;

    [GeneratedRegex("^[A-Za-z0-9_]{3,16}$")]
    public static partial Regex UsernameRegex();

    [GeneratedRegex(@"^[^\s@]+@[^\s@]+\.[^\s@]+$")]
    public static partial Regex EmailRegex();

    public static string Sha256Hex(string value)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public static string OfflineUuid(string username)
    {
        var bytes = MD5.HashData(Encoding.UTF8.GetBytes("OfflinePlayer:" + username));
        bytes[6] = (byte)((bytes[6] & 0x0f) | 0x30);
        bytes[8] = (byte)((bytes[8] & 0x3f) | 0x80);
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public static (string HashHex, string SaltHex) HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
        return (Convert.ToHexString(hash).ToLowerInvariant(), Convert.ToHexString(salt).ToLowerInvariant());
    }

    public static bool VerifyPassword(string password, string hashHex, string saltHex)
    {
        try
        {
            var salt = Convert.FromHexString(saltHex);
            var expected = Convert.FromHexString(hashHex);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    // Admin panelde guncel sifreyi gosterebilmek icin sifrenin sifreli (geri cozulebilir) kopyasi.
    // Anahtar PASSWORD_ENC_KEY ortam degiskeninden gelir; yoksa sabit varsayilan kullanilir.
    private const string DefaultPasswordEncKey = "torex-auth-password-enc-v1";

    private static byte[] PasswordEncKey()
    {
        var env = Environment.GetEnvironmentVariable("PASSWORD_ENC_KEY");
        var material = string.IsNullOrWhiteSpace(env) ? DefaultPasswordEncKey : env.Trim();
        return SHA256.HashData(Encoding.UTF8.GetBytes(material));
    }

    public static string? EncryptPassword(string password)
    {
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var plain = Encoding.UTF8.GetBytes(password);
            var cipher = new byte[plain.Length];
            var tag = new byte[16];
            using var aes = new AesGcm(PasswordEncKey(), 16);
            aes.Encrypt(nonce, plain, cipher, tag);
            var data = new byte[12 + 16 + cipher.Length];
            Buffer.BlockCopy(nonce, 0, data, 0, 12);
            Buffer.BlockCopy(tag, 0, data, 12, 16);
            Buffer.BlockCopy(cipher, 0, data, 28, cipher.Length);
            return Convert.ToBase64String(data);
        }
        catch
        {
            return null;
        }
    }

    public static string? DecryptPassword(string? encrypted)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(encrypted)) return null;
            var data = Convert.FromBase64String(encrypted);
            if (data.Length < 28) return null;
            var nonce = data.AsSpan(0, 12);
            var tag = data.AsSpan(12, 16);
            var cipher = data.AsSpan(28);
            var plain = new byte[cipher.Length];
            using var aes = new AesGcm(PasswordEncKey(), 16);
            aes.Decrypt(nonce, cipher, tag, plain);
            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return null;
        }
    }

    public static string NewToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    public static string NewCode() => RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");

    public static long Now() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
}
