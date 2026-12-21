using System;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Soenneker.Dtos.WebPush.SubscriptionKeys;

namespace Soenneker.WebPush.Util;

internal static class WebPushEncryption
{
    internal static ECParameters ReadPoint(ReadOnlySpan<byte> point)
    {
        if (point.Length != 65 || point[0] != 4)
            throw new ArgumentException("Expected an uncompressed P-256 public key.");

        return new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = point[1..33].ToArray(), Y = point[33..].ToArray() } };
    }

    private static ECDiffieHellman CreateReceiver(ReadOnlySpan<byte> receiverKey)
    {
        try
        {
            return ECDiffieHellman.Create(ReadPoint(receiverKey));
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException("Invalid browser P-256 public key.", nameof(receiverKey), ex);
        }
    }

    internal static byte[] Encrypt(WebPushSubscriptionKeys keys, string payload)
    {
        using var sender = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        Span<byte> salt = stackalloc byte[16];
        RandomNumberGenerator.Fill(salt);
        return Encrypt(keys, payload, sender, salt);
    }

    internal static byte[] Encrypt(WebPushSubscriptionKeys keys, string payload, ECDiffieHellman sender, ReadOnlySpan<byte> salt)
    {
        if (keys.P256dh is not { Length: 87 } || keys.Auth is not { Length: 22 } ||
            !Base64Url.IsValid(keys.P256dh) || !Base64Url.IsValid(keys.Auth))
            throw new ArgumentException("Expected unpadded base64url browser subscription keys.", nameof(keys));

        int length = Encoding.UTF8.GetByteCount(payload);
        if (length > 3993)
            throw new ArgumentOutOfRangeException(nameof(payload), "Web Push supports up to 3993 UTF-8 bytes.");

        ReadOnlySpan<byte> label = "WebPush: info\0"u8;
        Span<byte> info = stackalloc byte[label.Length + 2 * 65];
        label.CopyTo(info);
        Span<byte> receiverKey = info.Slice(label.Length, 65);
        if (Base64Url.DecodeFromChars(keys.P256dh, receiverKey) != receiverKey.Length)
            throw new ArgumentException("Expected an uncompressed P-256 public key.", nameof(keys));
        using var receiver = CreateReceiver(receiverKey);
        using ECDiffieHellmanPublicKey publicKey = receiver.PublicKey;
        ECPoint point = sender.ExportParameters(false).Q;
        Span<byte> senderKey = info[^65..];
        senderKey[0] = 4;
        point.X!.AsSpan().CopyTo(senderKey[1..33]);
        point.Y!.AsSpan().CopyTo(senderKey[33..]);
        byte[] shared = sender.DeriveRawSecretAgreement(publicKey);
        Span<byte> auth = stackalloc byte[16];
        Span<byte> ikm = stackalloc byte[32];
        Span<byte> key = stackalloc byte[16];
        Span<byte> nonce = stackalloc byte[12];
        try
        {
            if (Base64Url.DecodeFromChars(keys.Auth, auth) != auth.Length)
                throw new ArgumentException("Expected a 16-byte subscription authentication secret.", nameof(keys));

            // RFC 8291 sections 3.3 and 3.4. The receiver key always comes first.
            HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, ikm, auth, info);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, key, salt, "Content-Encoding: aes128gcm\0"u8);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, nonce, salt, "Content-Encoding: nonce\0"u8);

            // RFC 8188 header followed by a single final record and its authentication tag.
            byte[] body = new byte[86 + length + 1 + 16];
            salt.CopyTo(body);
            BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(16), 4096);
            body[20] = 65;
            senderKey.CopyTo(body.AsSpan(21));
            Span<byte> record = body.AsSpan(86, length + 1);
            Encoding.UTF8.GetBytes(payload, record);
            record[^1] = 2;
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, record, record, body.AsSpan(^16));
            return body;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(ikm);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(auth);
        }
    }
}
