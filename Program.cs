using System.Text.Json.Nodes;

// Local mock of "One Platform Authorizer" (v1/v2: authorized, bulk/authorized, filters).
// Decisions are taken by the Rego policies configured in "Rego:PolicyRoots" (evaluated by OPA, see RegoEngine).
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton(sp => new RegoEngine(
    sp.GetRequiredService<IConfiguration>(),
    sp.GetRequiredService<ILoggerFactory>().CreateLogger("Rego")));
var app = builder.Build();
var rego = app.Services.GetRequiredService<RegoEngine>();
var calls = new CallLog();

app.UseDefaultFiles();
app.UseStaticFiles();

// Records every /api call (request and response) for the home page.
app.Use(async (ctx, next) =>
{
    if (!ctx.Request.Path.StartsWithSegments("/api")) { await next(); return; }

    ctx.Request.EnableBuffering();
    string requestBody;
    using (var reader = new StreamReader(ctx.Request.Body, leaveOpen: true)) requestBody = await reader.ReadToEndAsync();
    ctx.Request.Body.Position = 0;

    var original = ctx.Response.Body;
    using var buffer = new MemoryStream();
    ctx.Response.Body = buffer;
    var sw = System.Diagnostics.Stopwatch.StartNew();
    try
    {
        await next();
    }
    catch (Exception ex)
    {
        ctx.Response.Clear();
        ctx.Response.StatusCode = 500;
        ctx.Response.ContentType = "application/json";
        await ctx.Response.WriteAsync(new JsonObject { ["status"] = "INTERNAL_SERVER_ERROR", ["message"] = ex.Message }.ToJsonString());
    }
    sw.Stop();

    buffer.Position = 0;
    var responseBody = await new StreamReader(buffer, leaveOpen: true).ReadToEndAsync();
    buffer.Position = 0;
    await buffer.CopyToAsync(original);
    ctx.Response.Body = original;

    calls.Add(id => new CallEntry(id, DateTime.UtcNow, ctx.Request.Method, ctx.Request.Path + ctx.Request.QueryString,
        ctx.Response.StatusCode, sw.ElapsedMilliseconds, requestBody, responseBody));
});

app.MapGet("/_calls", (long? after) => Results.Json(calls.Since(after ?? 0)));
app.MapDelete("/_calls", () => { calls.Clear(); return Results.NoContent(); });

IResult Error(int status, string name, string code, string message) =>
    Results.Json(new JsonObject
    {
        ["timestamp"] = DateTime.UtcNow.ToString("o"),
        ["status"] = name,
        ["code"] = code,
        ["message"] = message,
    }, statusCode: status);

bool IsBlank(JsonNode? n) => n is not JsonValue v || !v.TryGetValue<string>(out var s) || string.IsNullOrWhiteSpace(s);

string? Validate(JsonObject? req, bool needResources)
{
    if (req is null) return "Request body is required";
    if (req["identity"] is not JsonObject id || IsBlank(id["id"])) return "identity.id is required";
    if (IsBlank(req["action"])) return "action is required";
    if (needResources && req["resources"] is not JsonArray) return "resources must be an array";
    return null;
}

string Action(JsonObject req) => req["action"]!.GetValue<string>();

IResult PolicyNotFound(string action) =>
    Error(404, "NOT_FOUND", "POLICY_NOT_FOUND", $"policy '{action}' not found");

JsonObject V2Authorized(Dictionary<string, RegoEngine.Decision> decisions, bool metrics)
{
    var responses = new JsonObject();
    foreach (var (id, d) in decisions)
    {
        var single = new JsonObject
        {
            ["response"] = new JsonObject
            {
                ["result"] = d.Result,
                ["allows"] = d.Allows.DeepClone(),
                ["denies"] = d.Denies.DeepClone(),
            },
            ["decisionId"] = d.DecisionId,
        };
        if (metrics) single["metrics"] = d.Metrics?.DeepClone() ?? new JsonObject();
        responses[id] = single;
    }
    var res = new JsonObject { ["responses"] = responses, ["decisionId"] = Guid.NewGuid().ToString() };
    if (metrics) res["metrics"] = new JsonObject();
    return res;
}

bool Flag(HttpRequest r, string name) =>
    r.Query.TryGetValue(name, out var v) && bool.TryParse(v, out var b) && b;

// ---- v1 ----
app.MapPost("/api/v1/authorized", async (JsonObject? req) =>
{
    if (Validate(req, true) is { } err) return Error(400, "BAD_REQUEST", "BAD_REQUEST", err);
    if (!rego.HasPolicy(Action(req!))) return PolicyNotFound(Action(req!));
    var decisions = await rego.AuthorizeAsync(req!, false);
    var res = new JsonObject();
    foreach (var (id, d) in decisions)
        res[id] = new JsonObject
        {
            ["result"] = d.Result,
            ["violations"] = new JsonArray(d.Denies.Select(kv => (JsonNode)JsonValue.Create(kv.Value!.ToString())!).ToArray()),
        };
    return Results.Json(res);
});

app.MapPost("/api/v1/filters", async (JsonObject? req) =>
{
    if (Validate(req, false) is { } err) return Error(400, "BAD_REQUEST", "BAD_REQUEST", err);
    if (!rego.HasFragment(Action(req!))) return PolicyNotFound(Action(req!));
    return Results.Json(new JsonObject { ["result"] = await rego.FiltersAsync(req!) });
});

// ---- v2 ----
app.MapPost("/api/v2/authorized", async (JsonObject? req, HttpRequest http) =>
{
    if (Validate(req, true) is { } err) return Error(400, "BAD_REQUEST", "BAD_REQUEST", err);
    if (!rego.HasPolicy(Action(req!))) return PolicyNotFound(Action(req!));
    var metrics = Flag(http, "metrics");
    return Results.Json(V2Authorized(await rego.AuthorizeAsync(req!, metrics), metrics));
});

app.MapPost("/api/v2/bulk/authorized", async (JsonObject? req, HttpRequest http) =>
{
    if (req?["requests"] is not JsonObject requests)
        return Error(400, "BAD_REQUEST", "BAD_REQUEST", "requests must be an object");
    var metrics = Flag(http, "metrics");
    var responses = new JsonObject();
    foreach (var (key, value) in requests)
    {
        var item = value as JsonObject;
        var err = Validate(item, true);
        string? code = err is null ? null : "INVALID_REQUEST";
        if (err is null && !rego.HasPolicy(Action(item!)))
        {
            code = "POLICY_EVALUATION_ERROR";
            err = $"policy '{Action(item!)}' not found";
        }
        if (err is not null)
        {
            responses[key] = new JsonObject
            {
                ["status"] = "ERROR",
                ["response"] = null,
                ["error"] = new JsonObject { ["code"] = code, ["message"] = err },
            };
            continue;
        }
        try
        {
            responses[key] = new JsonObject
            {
                ["status"] = "OK",
                ["response"] = V2Authorized(await rego.AuthorizeAsync(item!, metrics), metrics),
                ["error"] = null,
            };
        }
        catch (Exception ex)
        {
            responses[key] = new JsonObject
            {
                ["status"] = "ERROR",
                ["response"] = null,
                ["error"] = new JsonObject { ["code"] = "POLICY_EVALUATION_ERROR", ["message"] = ex.Message },
            };
        }
    }
    var res = new JsonObject { ["responses"] = responses };
    if (metrics) res["metrics"] = new JsonObject();
    return Results.Json(res);
});

app.MapPost("/api/v2/filters", async (JsonObject? req, HttpRequest http) =>
{
    if (Validate(req, false) is { } err) return Error(400, "BAD_REQUEST", "BAD_REQUEST", err);
    if (!rego.HasFragment(Action(req!))) return PolicyNotFound(Action(req!));
    var res = new JsonObject { ["response"] = await rego.FiltersAsync(req!), ["decisionId"] = Guid.NewGuid().ToString() };
    if (Flag(http, "metrics")) res["metrics"] = new JsonObject();
    return Results.Json(res);
});

app.Lifetime.ApplicationStopping.Register(rego.Dispose);
app.Run();
