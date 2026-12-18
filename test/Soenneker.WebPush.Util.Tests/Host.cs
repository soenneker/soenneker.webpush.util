using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Serilog;
using Soenneker.Cryptography.Vapid;
using Soenneker.TestHosts.Unit;
using Soenneker.Utils.Test;
using Soenneker.WebPush.Util.Registrars;

namespace Soenneker.WebPush.Util.Tests;

public sealed class Host : UnitTestHost
{
    public override Task InitializeAsync()
    {
        SetupIoC(Services);

        return base.InitializeAsync();
    }

    private static void SetupIoC(IServiceCollection services)
    {
        services.AddLogging(builder =>
        {
            builder.AddSerilog(dispose: false);
        });

        IConfiguration config = TestUtil.BuildConfig();
        services.AddSingleton(config);

        services.AddWebPushUtilAsSingleton();
        services.Configure<WebPushOptions>(options =>
        {
            VapidKeyPair pair = VapidKeyGenerator.Generate();
            options.PublicKey = pair.PublicKey;
            options.PrivateKey = pair.PrivateKey;
            options.Subject = "mailto:test@example.com";
        });
    }
}
