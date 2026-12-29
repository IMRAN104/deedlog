using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;

namespace DeedLog.Tests;

public sealed class StatusPageTests : IDisposable
{
    private const string ExpectedCsp =
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; " +
        "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "deedlog-page-tests-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task Root_serves_the_status_page_as_utf8_html_with_security_headers()
    {
        await using var app = StartApi();
        var response = await app.CreateClient().GetAsync("/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", response.Content.Headers.ContentType?.CharSet);
        Assert.Equal(ExpectedCsp, Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal("no-referrer", Assert.Single(response.Headers.GetValues("Referrer-Policy")));
        Assert.True(response.Headers.CacheControl?.NoCache);
    }

    [Fact]
    public async Task Status_page_carries_the_brand_theme_and_language_hooks()
    {
        await using var app = StartApi();
        var html = await app.CreateClient().GetStringAsync("/");

        Assert.StartsWith("<!doctype html>", html);
        Assert.Contains("<title>DeedLog · Imran Emon</title>", html);
        Assert.Contains("Imran Emon", html);
        Assert.Contains("DeedLog", html);
        Assert.Contains("A record you can check for yourself.", html);
        Assert.Contains("localStorage.getItem(\"ie.theme\")", html);
        Assert.Contains("dataset.theme", html);
        Assert.Contains("aria-pressed", html);
        Assert.Contains("<option value=\"bn\" lang=\"bn\">বাংলা</option>", html);
        Assert.Contains("ie.lang", html);
        Assert.Contains("https://deedlog.demos.imranemon.xyz/\" aria-current=\"page\"", html);
    }

    [Fact]
    public async Task Status_page_loads_nothing_from_other_origins()
    {
        await using var app = StartApi();
        var html = await app.CreateClient().GetStringAsync("/");

        Assert.DoesNotContain("<script src", html);
        Assert.DoesNotContain("<link rel=\"stylesheet\"", html);
        Assert.DoesNotContain("@import", html);
    }

    [Theory]
    [InlineData("innerHTML")]
    [InlineData("outerHTML")]
    [InlineData("insertAdjacentHTML")]
    [InlineData("document.write")]
    [InlineData("eval(")]
    [InlineData("new Function")]
    public async Task Status_page_never_builds_html_or_code_from_strings(string banned)
    {
        await using var app = StartApi();
        var html = await app.CreateClient().GetStringAsync("/");

        Assert.DoesNotContain(banned, html);
    }

    [Fact]
    public async Task Head_on_the_root_returns_200_with_the_page_headers_and_no_body()
    {
        await using var app = StartApi();
        var http = app.CreateClient();

        var response = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head, "/"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(ExpectedCsp, Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
        Assert.Empty(await response.Content.ReadAsByteArrayAsync());
    }

    [Fact]
    public async Task Status_page_treats_5xx_replies_as_unconfirmed_and_links_to_the_cli()
    {
        await using var app = StartApi();
        var html = await app.CreateClient().GetStringAsync("/");

        // A 5xx can follow a committed entry, so it must take the no-retry path, not the plain error path.
        Assert.Contains("if (res.status >= 500) return unconfirmed(", html);
        Assert.Contains("https://github.com/IMRAN104/deedlog#cli", html);
        Assert.Contains("dotnet run --project src/DeedLog.Cli -- verify", html);
    }

    [Fact]
    public async Task Api_routes_keep_their_json_and_security_headers_stay_on_the_root()
    {
        await using var app = StartApi();
        var http = app.CreateClient();

        var sth = await http.GetAsync("/sth");
        Assert.Equal(HttpStatusCode.OK, sth.StatusCode);
        Assert.Equal("application/json", sth.Content.Headers.ContentType?.MediaType);
        Assert.False(sth.Headers.Contains("Content-Security-Policy"));

        var missing = await http.GetAsync("/index.html");
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/no-such-page")).StatusCode);
    }

    [Fact]
    public async Task Posting_to_the_root_is_not_allowed()
    {
        await using var app = StartApi();
        var response = await app.CreateClient().PostAsync("/", new StringContent("{}"));

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
    }

    private WebApplicationFactory<Program> StartApi() =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("DeedLog:DatabasePath", Path.Combine(_dataDir, "deedlog.db"));
            b.UseSetting("DeedLog:KeyPath", Path.Combine(_dataDir, "log.key"));
        });

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }
}
