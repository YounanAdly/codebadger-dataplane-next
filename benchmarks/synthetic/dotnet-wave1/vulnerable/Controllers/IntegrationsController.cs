using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class IntegrationsController : ControllerBase
{
    private readonly HttpClient _client = new HttpClient();
    private readonly string _root = Path.Combine(Directory.GetCurrentDirectory(), "uploads");

    public async Task<IActionResult> Preview()
    {
        var body = await _client.GetStringAsync(Request.Query["url"]);
        return Content(body);
    }

    public IActionResult Download()
    {
        var content = File.ReadAllText(Path.Combine(_root, Request.Query["file"]));
        return Content(content);
    }

    public IActionResult Export()
    {
        Process.Start("cmd.exe", $"/c {Request.Query["filter"]}");
        return Ok();
    }
}
