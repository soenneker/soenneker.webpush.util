using System;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Options;
using Soenneker.Dtos.HttpClientOptions;
using Soenneker.Dtos.WebPush.Subscriptions;
using Soenneker.Extensions.Task;
using Soenneker.Extensions.ValueTask;
using Soenneker.Utils.HttpClientCache.Abstract;
using Soenneker.WebPush.Util.Abstract;

namespace Soenneker.WebPush.Util;

public sealed class WebPushUtil(IHttpClientCache clients, IOptionsMonitor<WebPushOptions> options, TimeProvider clock) : IWebPushUtil
{
    internal const string ClientId = "Soenneker.WebPush.Util.WebPushUtil";
    private readonly VapidTokenCache _tokens = new(clock);

    public async ValueTask<HttpStatusCode> Send(WebPushSubscription subscription, string payload, int timeToLive = 300,
        CancellationToken cancellationToken = default)
        => (await SendWithResult(subscription, payload, timeToLive, cancellationToken).NoSync()).StatusCode;

    public async ValueTask<WebPushResult> SendWithResult(WebPushSubscription subscription, string payload, int timeToLive = 300,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(subscription);
        ArgumentNullException.ThrowIfNull(subscription.Keys);
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentOutOfRangeException.ThrowIfNegative(timeToLive);

        if (subscription.Endpoint is not { Length: > 0 and <= 2048 } ||
            !Uri.TryCreate(subscription.Endpoint, UriKind.Absolute, out Uri? endpoint) ||
            !endpoint.IsWellFormedOriginalString() || endpoint.Scheme != Uri.UriSchemeHttps || !endpoint.IsDefaultPort ||
            endpoint.UserInfo.Length != 0 || endpoint.Fragment.Length != 0 || !IsPushService(endpoint.IdnHost))
            throw new ArgumentException("Unsupported browser push endpoint.", nameof(subscription));

        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint);
        request.Headers.Authorization = _tokens.Get(endpoint, options.CurrentValue);
        request.Headers.Add("TTL", timeToLive.ToString(CultureInfo.InvariantCulture));
        request.Content = new ByteArrayContent(WebPushEncryption.Encrypt(subscription.Keys, payload));
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        request.Content.Headers.ContentEncoding.Add("aes128gcm");

        HttpClient client = await clients.Get(ClientId, CreateClientOptions, cancellationToken).NoSync();
        using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).NoSync();
        RetryConditionHeaderValue? retry = response.Headers.RetryAfter;
        return new WebPushResult(response.StatusCode, retry?.Date ?? (clock.GetUtcNow() + retry?.Delta));
    }

    internal static HttpClientOptions CreateClientOptions() => new()
    {
        AllowAutoRedirect = false,
        UseCookieContainer = false,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        Timeout = TimeSpan.FromSeconds(30),
        PooledConnectionLifetime = TimeSpan.FromMinutes(5)
    };

    private static bool IsPushService(string host) =>
        host is "fcm.googleapis.com" or "updates.push.services.mozilla.com" ||
        host.EndsWith(".push.apple.com", StringComparison.Ordinal) ||
        host.EndsWith(".notify.windows.com", StringComparison.Ordinal);
}
