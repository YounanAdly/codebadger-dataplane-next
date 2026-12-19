using System.Diagnostics;
using Newtonsoft.Json;

namespace Deep.Core;

public class SecureService
{
    private readonly HttpClient _client = new HttpClient();
    private readonly string _root = Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "uploads"));
    private readonly Dictionary<string, Uri> _allowed = new() { ["inventory"] = new Uri("https://api.example.invalid/inventory") };

    public Task<string> FetchAllowedAsync(string endpointId)
    {
        if (!_allowed.TryGetValue(endpointId, out var approvedUri)) throw new InvalidOperationException("blocked");
        return _client.GetStringAsync(approvedUri);
    }

    public string ReadAllowed(string fileId)
    {
        var names = new Dictionary<string, string> { ["report"] = "quarterly-report.csv" };
        if (!names.TryGetValue(fileId, out var storedName)) throw new InvalidOperationException("missing");
        var candidate = Path.GetFullPath(Path.Combine(_root, Path.GetFileName(storedName)));
        if (!candidate.StartsWith(_root + Path.DirectorySeparatorChar)) throw new InvalidOperationException("blocked");
        return File.ReadAllText(candidate);
    }

    public void RunSafe(string filter)
    {
        var psi = new ProcessStartInfo("git") { UseShellExecute = false };
        psi.ArgumentList.Add("status");
        psi.ArgumentList.Add(filter);
        Process.Start(psi);
    }

    public object? ParseSafe(string payload) => JsonConvert.DeserializeObject<OrderDto>(payload);

    public Task<int> SafeQueryAsync(string customerId) => new OrderRepository(new AppDbContext()).FindSafeAsync(customerId);
}
