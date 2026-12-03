using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

// Evaluates the Rego policies through an OPA server started as a child process.
// Mirrors the rego-policies pipeline: for every policy package found in the configured roots a "system"
// wrapper (from main/platform/private/templates/system-policy.rego.tpl) is generated, exposing
// `_responses_map` (boolean policies) which is what the Authorizer queries.
public sealed partial class RegoEngine : IDisposable
{
    public sealed record Policy(string Package, string File);

    private readonly ILogger _log;
    private readonly HttpClient _http = new();
    private Process? _opa;

    // key: package name (e.g. "tse.finance_light.v1.registrazioni_primanota")
    public Dictionary<string, Policy> Policies { get; } = new(StringComparer.Ordinal);

    // Policies/roles assigned in configuration: Policies = on the user (any resource), Workspaces = per workspace id.
    public sealed class UserAssignment
    {
        public string[] Policies { get; set; } = [];
        public Dictionary<string, WorkspaceAssignment> Workspaces { get; set; } = [];
    }

    public sealed class WorkspaceAssignment
    {
        public string[] Policies { get; set; } = [];
        public bool IsAdmin { get; set; }
        public bool IsOwner { get; set; }
    }

    private readonly Dictionary<string, UserAssignment> _assignments;

    // Adds the configured assignments to identity.profile as permissions (what `_is_granted` looks at):
    // identity.permissions for user-level ones, identity.scopes[<workspaceId>] (type WORKSPACE) for workspace ones.
    private JsonNode IdentityWithAssignments(JsonObject request)
    {
        var identity = request["identity"]!.DeepClone().AsObject();
        var userId = identity["id"]!.GetValue<string>();
        var match = _assignments.FirstOrDefault(kv => string.Equals(kv.Key, userId, StringComparison.OrdinalIgnoreCase));
        if (match.Value is not { } a) return identity;

        var profile = identity["profile"] as JsonObject ?? (JsonObject)(identity["profile"] = new JsonObject());
        static JsonObject Permission(string policy) => new() { ["name"] = policy.Replace(':', '.') };

        if (a.Policies.Length > 0)
        {
            var perms = profile["permissions"] as JsonArray ?? (JsonArray)(profile["permissions"] = new JsonArray());
            foreach (var p in a.Policies) perms.Add(Permission(p));
        }
        foreach (var (workspaceId, ws) in a.Workspaces)
        {
            var scopes = profile["scopes"] as JsonObject ?? (JsonObject)(profile["scopes"] = new JsonObject());
            var scope = scopes[workspaceId] as JsonObject ?? (JsonObject)(scopes[workspaceId] = new JsonObject { ["type"] = "WORKSPACE" });
            var perms = scope["permissions"] as JsonArray ?? (JsonArray)(scope["permissions"] = new JsonArray());
            foreach (var p in ws.Policies) perms.Add(Permission(p));
            if (ws.IsOwner) perms.Add(Permission("core.legacy.v1.owner"));
            if (ws.IsAdmin) perms.Add(Permission("core.legacy.v1.admin"));
        }
        return identity;
    }

    public RegoEngine(IConfiguration cfg, ILogger log)
    {
        _log = log;
        var roots = cfg.GetSection("Rego:PolicyRoots").Get<string[]>() ?? [];
        var platform = cfg["Rego:PlatformPath"] ?? throw new InvalidOperationException("Rego:PlatformPath is required");
        var opaPath = Path.GetFullPath(cfg["Rego:OpaPath"] ?? Path.Combine(AppContext.BaseDirectory, "opa.exe"));
        var env = cfg["Rego:Env"] ?? "test";
        _assignments = cfg.GetSection("Assignments:Users").Get<Dictionary<string, UserAssignment>>() ?? [];

        var template = File.ReadAllText(Path.Combine(platform, "private", "templates", "system-policy.rego.tpl"));
        var wrappers = Path.Combine(Path.GetTempPath(), "LocalPolicyManager", "wrappers");
        if (Directory.Exists(wrappers)) Directory.Delete(wrappers, true);
        Directory.CreateDirectory(wrappers);

        foreach (var root in roots.Where(Directory.Exists))
        foreach (var file in Directory.EnumerateFiles(root, "*.rego", SearchOption.AllDirectories))
        {
            if (file.EndsWith("_test.rego", StringComparison.OrdinalIgnoreCase)) continue;
            var m = PackageRegex().Match(File.ReadAllText(file));
            if (!m.Success) continue;
            var pkg = m.Groups[1].Value;
            Policies[pkg] = new Policy(pkg, file);
            File.WriteAllText(Path.Combine(wrappers, $"system.{pkg}.rego"), template.Replace("__PACKAGE_NAME__", pkg));
        }

        var port = FreePort();
        var psi = new ProcessStartInfo(opaPath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in new[] { "run", "--server", "--addr", $"127.0.0.1:{port}", "--log-level", "error" }) psi.ArgumentList.Add(a);
        foreach (var p in roots.Where(Directory.Exists).Append(platform).Append(wrappers)) psi.ArgumentList.Add(p);
        psi.Environment["ENV"] = env;
        psi.Environment["GET_WORKSPACE_DATA_FROM_PIP"] = "false";
        psi.Environment["GET_WORKSPACE_DATA_FROM_AUTHORIZER"] = "true";

        _opa = Process.Start(psi) ?? throw new InvalidOperationException("Cannot start OPA");
        _opa.OutputDataReceived += (_, e) => { if (e.Data is not null) _log.LogInformation("opa: {Line}", e.Data); };
        _opa.ErrorDataReceived += (_, e) => { if (e.Data is not null) _log.LogError("opa: {Line}", e.Data); };
        _opa.BeginOutputReadLine();
        _opa.BeginErrorReadLine();
        _http.BaseAddress = new Uri($"http://127.0.0.1:{port}");
        WaitReady();
        _log.LogInformation("OPA ready on port {Port}; {Count} policy packages loaded", port, Policies.Count);
    }

    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private void WaitReady()
    {
        for (var i = 0; i < 100; i++)
        {
            if (_opa!.HasExited) throw new InvalidOperationException("OPA exited at startup (invalid policies?)");
            try
            {
                if (_http.GetAsync("/health").GetAwaiter().GetResult().IsSuccessStatusCode) return;
            }
            catch (HttpRequestException) { }
            Thread.Sleep(100);
        }
        throw new TimeoutException("OPA did not become ready");
    }

    // "tse:finance_light:v1:registrazioni_primanota" -> "tse.finance_light.v1.registrazioni_primanota"
    public static string ActionToPackage(string action) => action.Replace(':', '.');

    public bool HasPolicy(string action) => Policies.ContainsKey(ActionToPackage(action));

    public bool HasFragment(string action) => Policies.ContainsKey("fragments." + ActionToPackage(action));

    public sealed record Decision(bool Result, JsonObject Allows, JsonObject Denies, JsonNode? Metrics, string DecisionId);

    // Evaluates the policy for each resource of the request (input: identity + resources).
    public async Task<Dictionary<string, Decision>> AuthorizeAsync(JsonObject request, bool metrics)
    {
        var pkg = ActionToPackage(request["action"]!.GetValue<string>());
        var input = new JsonObject
        {
            ["identity"] = IdentityWithAssignments(request),
            ["resources"] = (request["resources"] ?? new JsonArray()).DeepClone(),
        };
        var url = $"/v1/data/{pkg.Replace('.', '/')}/_responses_map" + (metrics ? "?metrics=true" : "");
        var body = await PostAsync(url, new JsonObject { ["input"] = input });

        var map = body["result"] as JsonObject ?? [];
        var result = new Dictionary<string, Decision>();
        foreach (var (id, node) in map)
        {
            var r = node!.AsObject();
            result[id] = new Decision(
                r["__authorized"]?.GetValue<bool>() ?? false,
                (r["allows"] as JsonObject)?.DeepClone().AsObject() ?? [],
                (r["denies"] as JsonObject)?.DeepClone().AsObject() ?? [],
                body["metrics"]?.DeepClone(),
                body["decision_id"]?.GetValue<string>() ?? Guid.NewGuid().ToString());
        }
        return result;
    }

    // Partial evaluation of the fragment policy (unknowns from its `compile.unknowns` annotation),
    // translated to a UCAST query.
    public async Task<JsonObject> FiltersAsync(JsonObject request)
    {
        var pkg = "fragments." + ActionToPackage(request["action"]!.GetValue<string>());
        var unknowns = UnknownsRegex().Match(File.ReadAllText(Policies[pkg].File)) is { Success: true } um
            ? um.Groups[1].Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : ["input.resource"];
        var compile = new JsonObject
        {
            ["query"] = $"data.{pkg}.authorized == true",
            ["input"] = new JsonObject { ["identity"] = IdentityWithAssignments(request) },
            ["unknowns"] = new JsonArray(unknowns.Select(u => (JsonNode)JsonValue.Create(u)!).ToArray()),
        };
        var body = await PostAsync("/v1/compile", compile);
        var queries = body["result"]?["queries"] as JsonArray;

        // no queries => never true => match nothing ("or" without conditions); empty query => everything
        var conditions = new JsonArray();
        if (queries is not null)
            foreach (var q in queries)
            {
                var exprs = new JsonArray();
                foreach (var e in q!.AsArray()) exprs.Add(ToUcast(e!));
                conditions.Add(new JsonObject { ["type"] = "compound", ["operator"] = "and", ["value"] = exprs });
            }
        return new JsonObject
        {
            ["ucast"] = new JsonObject
            {
                ["query"] = new JsonObject { ["type"] = "compound", ["operator"] = "or", ["value"] = conditions },
            },
        };
    }

    private static readonly Dictionary<string, string> Ops = new()
    {
        ["eq"] = "eq", ["equal"] = "eq", ["neq"] = "ne", ["lt"] = "lt", ["lte"] = "lte", ["gt"] = "gt", ["gte"] = "gte",
        ["internal.member_2"] = "in", ["contains"] = "contains", ["startswith"] = "startswith", ["endswith"] = "endswith",
    };

    private static JsonNode ToUcast(JsonNode expr)
    {
        var terms = expr["terms"]!.AsArray();
        var op = terms[0]!["value"]!.AsArray().Select(t => t!["value"]!.ToString()).Aggregate((a, b) => a + "." + b);
        if (!Ops.TryGetValue(op, out var ucastOp))
            throw new NotSupportedException($"Partial evaluation produced unsupported expression '{op}'");

        // for `in` the member comes first, for the others the field is the first ref operand
        var refTerm = terms.Skip(1).FirstOrDefault(t => t!["type"]!.ToString() == "ref");
        var valTerm = terms.Skip(1).FirstOrDefault(t => !ReferenceEquals(t, refTerm));
        var field = string.Join('.', refTerm!["value"]!.AsArray().Skip(1).Select(t => t!["value"]!.ToString()));
        return new JsonObject
        {
            ["type"] = "field",
            ["operator"] = ucastOp,
            ["field"] = field,
            ["value"] = TermValue(valTerm!),
        };
    }

    private static JsonNode? TermValue(JsonNode term) => term["type"]!.ToString() switch
    {
        "array" or "set" => new JsonArray(term["value"]!.AsArray().Select(t => TermValue(t!)).ToArray()),
        "ref" => new JsonObject { ["field"] = string.Join('.', term["value"]!.AsArray().Skip(1).Select(t => t!["value"]!.ToString())) },
        _ => term["value"]?.DeepClone(),
    };

    private async Task<JsonObject> PostAsync(string url, JsonObject payload)
    {
        using var resp = await _http.PostAsync(url, new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json"));
        var text = await resp.Content.ReadAsStringAsync();
        if (!resp.IsSuccessStatusCode) throw new InvalidOperationException($"OPA error {(int)resp.StatusCode}: {text}");
        return JsonNode.Parse(text)!.AsObject();
    }

    public void Dispose()
    {
        if (_opa is { HasExited: false }) _opa.Kill(true);
        _http.Dispose();
    }

    [GeneratedRegex(@"^\s*package\s+([\w.]+)", RegexOptions.Multiline)]
    private static partial Regex PackageRegex();

    [GeneratedRegex(@"unknowns:\s*\[([^\]]*)\]")]
    private static partial Regex UnknownsRegex();
}
