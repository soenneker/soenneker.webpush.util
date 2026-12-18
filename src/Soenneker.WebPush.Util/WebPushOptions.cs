namespace Soenneker.WebPush.Util;

/// <summary>Application server credentials for VAPID (RFC 8292).</summary>
public sealed class WebPushOptions
{
    /// <summary>Base64url-encoded uncompressed P-256 point used when subscribing the browser.</summary>
    public string PublicKey { get; set; } = "";

    /// <summary>Base64url-encoded 32-byte P-256 private key.</summary>
    public string PrivateKey { get; set; } = "";

    /// <summary>Contact URI beginning with mailto: or https://.</summary>
    public string Subject { get; set; } = "";
}
