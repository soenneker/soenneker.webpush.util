using System;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Soenneker.Utils.HttpClientCache.Registrar;
using Soenneker.WebPush.Util.Abstract;

namespace Soenneker.WebPush.Util.Registrars;

/// <summary>Registers Web Push delivery and its shared HTTP client cache.</summary>
public static class WebPushUtilRegistrar
{
    /// <summary>Shares one sender and its VAPID tokens across scopes.</summary>
    public static IServiceCollection AddWebPushUtilAsSingleton(this IServiceCollection services)
    {
        AddDependencies(services);
        services.TryAddSingleton<IWebPushUtil, WebPushUtil>();
        return services;
    }

    /// <summary>Creates a sender per scope while reusing the shared HTTP client.</summary>
    public static IServiceCollection AddWebPushUtilAsScoped(this IServiceCollection services)
    {
        AddDependencies(services);
        services.TryAddScoped<IWebPushUtil, WebPushUtil>();
        return services;
    }

    private static void AddDependencies(IServiceCollection services)
    {
        services.AddHttpClientCacheAsSingleton();
        services.AddOptions<WebPushOptions>();
        services.TryAddSingleton(TimeProvider.System);
    }
}
