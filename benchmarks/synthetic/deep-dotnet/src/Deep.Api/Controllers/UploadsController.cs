using Microsoft.AspNetCore.Mvc;

namespace Deep.Api.Controllers;

[ApiController]
[Route("api/uploads")]
[Authorize]
public class UploadsController : ControllerBase
{
    private readonly string _root = Path.Combine(Directory.GetCurrentDirectory(), "uploads");

    [HttpPost]
    public IActionResult Upload(IFormFile file)
    {
        var target = Path.Combine(_root, file.FileName);
        using var stream = System.IO.File.Create(target);
        file.CopyTo(stream);
        return Ok();
    }

    [HttpGet("reports")]
    public IActionResult Render([FromQuery] string reportHtml)
    {
        return Content(Html.Raw(reportHtml).ToString());
    }
}
