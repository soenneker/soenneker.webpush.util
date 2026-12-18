using System;
using System.Buffers.Text;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Soenneker.Cryptography.Vapid;
using Soenneker.Dtos.WebPush.SubscriptionKeys;
using Soenneker.Dtos.WebPush.Subscriptions;
using Soenneker.Tests.HostedUnit;
using Soenneker.Utils.HttpClientCache.Abstract;
using Soenneker.WebPush.Util.Abstract;

namespace Soenneker.WebPush.Util.Tests;

[ClassDataSource<Host>(Shared = SharedType.PerTestSession)]
public sealed class WebPushUtilTests(Host host) : HostedUnitTest(host)
{
    private IWebPushUtil Sender()
    {
        Resolve<IHttpClientCache>(true).GetSync(WebPushUtil.ClientId, static () =>
        {
            var options = WebPushUtil.CreateClientOptions();
            options.DelegatingHandlerFactories = [static () => new PushTestHandler()];
            return options;
        });
        return Resolve<IWebPushUtil>(true);
    }

    private static readonly WebPushSubscriptionKeys Keys = new(
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "BTBZMqHH6r4Tts7J_aSIgg");

    [Test]
    public async Task MatchesRfc8291AppendixA()
    {
        ECParameters parameters = WebPushEncryption.ReadPoint(Base64Url.DecodeFromChars(
            "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"));
        parameters.D = Base64Url.DecodeFromChars("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw");
        using var sender = ECDiffieHellman.Create(parameters);
        byte[] body = WebPushEncryption.Encrypt(Keys, "When I grow up, I want to be a watermelon", sender,
            Base64Url.DecodeFromChars("DGv6ra1nlYgDCS1FRnbzlw"));

        await Assert.That(Base64Url.EncodeToString(body.AsSpan(0, 86))).IsEqualTo(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8");
        await Assert.That(Base64Url.EncodeToString(body.AsSpan(86))).IsEqualTo(
            "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ");
    }

    [Test]
    public async Task SignsForPushServiceOrigin()
    {
        WebPushOptions options = Resolve<IOptions<WebPushOptions>>(true).Value;
        var header = new VapidTokenCache(TimeProvider.System).Get(new Uri("https://fcm.googleapis.com/send/example"), options);
        string[] parts = header.Parameter![2..].Split(',')[0].Split('.');
        using var claims = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
        await Assert.That(claims.RootElement.GetProperty("aud").GetString()).IsEqualTo("https://fcm.googleapis.com");
        await Assert.That(claims.RootElement.GetProperty("sub").GetString()).IsEqualTo(options.Subject);
        using var verifier = ECDsa.Create(WebPushEncryption.ReadPoint(Base64Url.DecodeFromChars(options.PublicKey)));
        await Assert.That(verifier.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"),
            Base64Url.DecodeFromChars(parts[2]), HashAlgorithmName.SHA256)).IsTrue();
    }

    [Test]
    public async Task SendsMaximumPayloadAndReturnsGone()
    {
        var subscription = new WebPushSubscription("https://fcm.googleapis.com/send/example", null, Keys);
        var result = await Sender().Send(subscription, new string('a', 3993));
        await Assert.That(result).IsEqualTo(HttpStatusCode.Gone);
    }

    [Test]
    public async Task RejectsUntrustedHosts()
    {
        var subscription = new WebPushSubscription("https://fcm.googleapis.com.example.org/send/example", null, Keys);
        var util = Sender();
        await Assert.That(async () => await util.Send(subscription, "test")).Throws<ArgumentException>();
    }

    [Test]
    public async Task LimitsUtf8BytesInsteadOfCharacterCount()
    {
        var subscription = new WebPushSubscription("https://fcm.googleapis.com/send/example", null, Keys);
        var util = Sender();
        await Assert.That(async () => await util.Send(subscription, new string('é', 1997))).Throws<ArgumentOutOfRangeException>();
    }

    [Test]
    public async Task ReportsRetryAfterWithoutRetrying()
    {
        var subscription = new WebPushSubscription("https://fcm.googleapis.com/busy", null, Keys);
        var before = DateTimeOffset.UtcNow;
        WebPushResult result = await Sender().SendWithResult(subscription, "test");
        await Assert.That(result.StatusCode).IsEqualTo(HttpStatusCode.TooManyRequests);
        await Assert.That(result.RetryAfter >= before.AddMinutes(2) && result.RetryAfter <= DateTimeOffset.UtcNow.AddMinutes(2)).IsTrue();
    }

    [Test]
    public async Task PropagatesCancellation()
    {
        var subscription = new WebPushSubscription("https://fcm.googleapis.com/wait", null, Keys);
        using var cancellation = new CancellationTokenSource();
        var pending = Sender().Send(subscription, "test", cancellationToken: cancellation.Token).AsTask();
        cancellation.Cancel();
        await Assert.That(async () => await pending).Throws<OperationCanceledException>();
    }

    [Test]
    public async Task ConcurrentSendsShareTheCachedClient()
    {
        var sender = Sender();
        var subscription = new WebPushSubscription("https://updates.push.services.mozilla.com/ok", null, Keys);
        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(async () => await sender.Send(subscription, i.ToString()))));
        await Assert.That(results.All(status => status == HttpStatusCode.Created)).IsTrue();
    }

    [Test]
    public async Task ReusesTokensOnlyForTheSameOriginAndCurrentCredentials()
    {
        var clock = new FakeTimeProvider();
        var cache = new VapidTokenCache(clock);
        var options = Resolve<IOptions<WebPushOptions>>(true).Value;
        var first = new Uri("https://fcm.googleapis.com/a");
        var header = cache.Get(first, options);
        clock.Advance(TimeSpan.FromMinutes(715) - TimeSpan.FromTicks(1));
        await Assert.That(cache.Get(new Uri("https://fcm.googleapis.com/b"), options)).IsSameReferenceAs(header);
        await Assert.That(cache.Get(new Uri("https://web.push.apple.com/a"), options).Parameter).IsNotEqualTo(header.Parameter);
        clock.Advance(TimeSpan.FromTicks(1));
        var refreshed = cache.Get(first, options);
        await Assert.That(refreshed.Parameter).IsNotEqualTo(header.Parameter);
        var pair = VapidKeyGenerator.Generate();
        var rotated = new WebPushOptions { PublicKey = pair.PublicKey, PrivateKey = pair.PrivateKey, Subject = options.Subject };
        var current = cache.Get(first, rotated);
        await Assert.That(current.Parameter).EndsWith(pair.PublicKey);
        await Assert.That(cache.Get(first, options)).IsSameReferenceAs(refreshed);
        await Assert.That(cache.Get(first, rotated)).IsSameReferenceAs(current);
    }

    [Test]
    public async Task UsesFreshSaltAndEphemeralKeys()
    {
        byte[] first = WebPushEncryption.Encrypt(Keys, "test");
        byte[] second = WebPushEncryption.Encrypt(Keys, "test");
        await Assert.That(first.AsSpan(0, 16).SequenceEqual(second.AsSpan(0, 16))).IsFalse();
        await Assert.That(first.AsSpan(21, 65).SequenceEqual(second.AsSpan(21, 65))).IsFalse();
    }

    [Test]
    [Arguments("http://fcm.googleapis.com/send")]
    [Arguments("https://user@fcm.googleapis.com/send")]
    [Arguments("https://fcm.googleapis.com:8443/send")]
    [Arguments("https://web.push.apple.com/send#fragment")]
    [Arguments("https://fakepush.apple.com/send")]
    [Arguments("https://127.0.0.1/send")]
    public async Task RejectsInvalidEndpointForms(string endpoint)
    {
        var subscription = new WebPushSubscription(endpoint, null, Keys);
        await Assert.That(async () => await Sender().Send(subscription, "test")).Throws<ArgumentException>();
    }

    [Test]
    public async Task RejectsMalformedSubscriptionKeys()
    {
        var keys = new WebPushSubscriptionKeys(Keys.P256dh, "bad");
        var subscription = new WebPushSubscription("https://fcm.googleapis.com/ok", null, keys);
        await Assert.That(async () => await Sender().Send(subscription, "test")).Throws<ArgumentException>();
    }

    [Test]
    public async Task RejectsMismatchedSigningKeys()
    {
        var options = new WebPushOptions
        {
            PublicKey = VapidKeyGenerator.Generate().PublicKey,
            PrivateKey = VapidKeyGenerator.Generate().PrivateKey,
            Subject = "mailto:test@example.com"
        };
        var cache = new VapidTokenCache(TimeProvider.System);
        await Assert.That(() => cache.Get(new Uri("https://fcm.googleapis.com/"), options))
                    .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task RejectsNegativeTimeToLive()
    {
        var subscription = new WebPushSubscription("https://fcm.googleapis.com/ok", null, Keys);
        await Assert.That(async () => await Sender().Send(subscription, "test", -1)).Throws<ArgumentOutOfRangeException>();
    }
}
