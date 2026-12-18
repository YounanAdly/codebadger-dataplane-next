using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class IntegrationsController : ControllerBase
{
    private readonly HttpClient _client = new HttpClient();
    private readonly string _root = Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "uploads"));

    public async Task<IActionResult> Preview(string endpointId)
    {
        var allowedEndpoints = new Dictionary<string, Uri> { ["inventory"] = new Uri("https://api.example.invalid/inventory") };
        if (!allowedEndpoints.TryGetValue(endpointId, out var approvedUri)) return BadRequest();
        var body = await _client.GetStringAsync(approvedUri);
        return Content(body);
    }

    public IActionResult Download(string fileId)
    {
        var storedNames = new Dictionary<string, string> { ["report"] = "quarterly-report.csv" };
        if (!storedNames.TryGetValue(fileId, out var storedName)) return NotFound();
        var candidate = Path.GetFullPath(Path.Combine(_root, Path.GetFileName(storedName)));
        if (!candidate.StartsWith(_root + Path.DirectorySeparatorChar)) return BadRequest();
        return PhysicalFile(candidate, "text/csv");
    }

    public IActionResult Export(string filter)
    {
        var psi = new ProcessStartInfo("git") { UseShellExecute = false };
        psi.ArgumentList.Add("status");
        psi.ArgumentList.Add(filter);
        Process.Start(psi);
        return Ok();
    }
}
