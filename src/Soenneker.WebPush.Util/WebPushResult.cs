using System;
using System.Net;

namespace Soenneker.WebPush.Util;

/// <summary>Push service response. Acceptance does not guarantee delivery to a device.</summary>
/// <param name="StatusCode">HTTP status returned by the push service.</param>
/// <param name="RetryAfter">Suggested UTC retry time, if the service supplied a valid Retry-After header.</param>
public readonly record struct WebPushResult(HttpStatusCode StatusCode, DateTimeOffset? RetryAfter);
