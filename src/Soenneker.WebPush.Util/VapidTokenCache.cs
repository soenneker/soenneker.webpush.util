using System;
using System.Buffers;
using System.Buffers.Text;
using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Soenneker.Dictionaries.SingletonKeys.AbsoluteExpiration;

namespace Soenneker.WebPush.Util;

internal sealed class VapidTokenCache(TimeProvider clock)
{
    private static readonly string _header = Base64Url.EncodeToString("{\"typ\":\"JWT\",\"alg\":\"ES256\"}"u8);
    private static readonly TimeSpan _lifetime = TimeSpan.FromHours(12);
    private static readonly TimeSpan _refreshBefore = TimeSpan.FromMinutes(5);

    // Each options reload has its own origin cache. In-flight sends can finish with their
    // original credentials without keeping those credentials alive after rotation.
    private readonly ConditionalWeakTable<WebPushOptions, AbsoluteExpirationSingletonKeyDictionary<string, AuthenticationHeaderValue>> _caches = new();

    internal AuthenticationHeaderValue Get(Uri endpoint, WebPushOptions credentials)
    {
        if (!_caches.TryGetValue(credentials, out var tokens))
            tokens = _caches.GetValue(credentials, CreateCache);

        return tokens.GetSync(endpoint.GetLeftPart(UriPartial.Authority));
    }

    private AbsoluteExpirationSingletonKeyDictionary<string, AuthenticationHeaderValue> CreateCache(WebPushOptions credentials)
        => new(_lifetime - _refreshBefore, origin => CreateHeader(origin, credentials), capacity: 64, timeProvider: clock);

    private AuthenticationHeaderValue CreateHeader(string origin, WebPushOptions credentials)
    {
        try
        {
            return Sign(origin, credentials, clock.GetUtcNow() + _lifetime);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
        {
            throw new InvalidOperationException("Unable to sign with the configured VAPID key pair.", ex);
        }
    }

    private static AuthenticationHeaderValue Sign(string origin, WebPushOptions credentials, DateTimeOffset expires)
    {
        if (!Uri.TryCreate(credentials.Subject, UriKind.Absolute, out Uri? subject) ||
            !subject.IsWellFormedOriginalString() || subject.Host.Length == 0 ||
            !(subject.Scheme == "mailto" && subject.UserInfo.Length > 0 || subject.Scheme == "https" && subject.UserInfo.Length == 0))
            throw new InvalidOperationException("Configure a mailto: or HTTPS VAPID subject.");

        if (credentials.PublicKey is not { Length: 87 } || credentials.PrivateKey is not { Length: 43 } ||
            !Base64Url.IsValid(credentials.PublicKey) || !Base64Url.IsValid(credentials.PrivateKey))
            throw new InvalidOperationException("Configure unpadded base64url P-256 VAPID keys.");

        var claims = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(claims))
        {
            writer.WriteStartObject();
            writer.WriteString("aud", origin);
            writer.WriteNumber("exp", expires.ToUnixTimeSeconds());
            writer.WriteString("sub", credentials.Subject);
            writer.WriteEndObject();
        }

        string token = $"{_header}.{Base64Url.EncodeToString(claims.WrittenSpan)}";
        Span<byte> publicKey = stackalloc byte[65];
        if (Base64Url.DecodeFromChars(credentials.PublicKey, publicKey) != publicKey.Length)
            throw new InvalidOperationException("Expected an uncompressed P-256 public key.");
        ECParameters parameters = WebPushEncryption.ReadPoint(publicKey);

        using var verifier = ECDsa.Create(parameters);
        parameters.D = Base64Url.DecodeFromChars(credentials.PrivateKey);
        try
        {
            using var signer = ECDsa.Create(parameters);
            Span<byte> data = token.Length <= 512 ? stackalloc byte[token.Length] : new byte[token.Length];
            Encoding.ASCII.GetBytes(token, data);
            Span<byte> signature = stackalloc byte[64];
            signer.SignData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (!verifier.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                throw new InvalidOperationException("The VAPID private and public keys do not match.");

            return new AuthenticationHeaderValue("vapid", $"t={token}.{Base64Url.EncodeToString(signature)}, k={Base64Url.EncodeToString(publicKey)}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(parameters.D);
        }
    }
}
