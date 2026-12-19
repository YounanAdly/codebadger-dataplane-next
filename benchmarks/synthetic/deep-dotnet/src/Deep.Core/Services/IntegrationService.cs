using System.Text.Json;
using Newtonsoft.Json;

namespace Deep.Core;

public class IntegrationService
{
    private readonly HttpClient _client = new HttpClient();
    private readonly string _root = Path.Combine(Directory.GetCurrentDirectory(), "uploads");

    public Task<string> FetchAsync(string url) => _client.GetStringAsync(url);

    public string ReadFile(string name) => File.ReadAllText(Path.Combine(_root, name));

    public object? ParsePayload(string payload)
    {
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        return JsonConvert.DeserializeObject<object>(payload, settings);
    }
}
