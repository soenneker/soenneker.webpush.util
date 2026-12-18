using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;

namespace Soenneker.WebPush.Util.Tests;

internal sealed class PushTestHandler : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (InnerHandler is not SocketsHttpHandler { AllowAutoRedirect: false, UseCookies: false })
            throw new InvalidOperationException("Expected a redirect-free, cookie-free Web Push handler.");

        if (request.Method != HttpMethod.Post || request.Headers.Authorization?.Scheme != "vapid" ||
            string.Join(",", request.Headers.GetValues("TTL")) != "300" ||
            request.Content?.Headers.ContentType?.MediaType != "application/octet-stream" ||
            !request.Content.Headers.ContentEncoding.Contains("aes128gcm"))
            throw new InvalidOperationException("Unexpected Web Push request.");

        byte[] body = await request.Content.ReadAsByteArrayAsync(cancellationToken);
        switch (request.RequestUri!.AbsolutePath)
        {
            case "/send/example" when body.Length == 4096:
                return new HttpResponseMessage(HttpStatusCode.Gone);
            case "/busy":
                return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMinutes(2)) }
                };
            case "/wait":
                await Task.Delay(Timeout.Infinite, cancellationToken);
                break;
            case "/ok":
                return new HttpResponseMessage(HttpStatusCode.Created);
        }

        throw new InvalidOperationException("Unexpected test request.");
    }
}
