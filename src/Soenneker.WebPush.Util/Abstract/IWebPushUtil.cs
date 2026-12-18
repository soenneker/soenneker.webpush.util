using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Soenneker.Dtos.WebPush.Subscriptions;

namespace Soenneker.WebPush.Util.Abstract;

/// <summary>Sends encrypted browser notifications to Web Push services.</summary>
public interface IWebPushUtil
{
    /// <summary>
    /// Sends one UTF-8 payload of up to 3993 bytes. The TTL is in seconds.
    /// Returns the push service status without retrying. A 404 or 410 indicates a stale subscription.
    /// Supports the Google, Mozilla, Apple and Windows push endpoints. Redirects are disabled.
    /// Configure WebPushOptions with the application's VAPID credentials before sending.
    /// </summary>
    /// <exception cref="System.ArgumentException">The endpoint, browser keys, payload or TTL are invalid.</exception>
    /// <exception cref="System.InvalidOperationException">VAPID credentials are missing or invalid.</exception>
    /// <exception cref="System.Net.Http.HttpRequestException">The push service could not be reached.</exception>
    /// <exception cref="System.OperationCanceledException">The request was canceled or timed out.</exception>
    ValueTask<HttpStatusCode> Send(WebPushSubscription subscription, string payload, int timeToLive = 300,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Sends one notification with the same validation as <see cref="Send"/> and includes the service's suggested retry time.
    /// The caller controls retry policy. Cancellation and transport failures propagate to the caller.
    /// </summary>
    ValueTask<WebPushResult> SendWithResult(WebPushSubscription subscription, string payload, int timeToLive = 300,
        CancellationToken cancellationToken = default);
}
