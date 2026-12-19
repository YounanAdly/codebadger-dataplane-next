using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Deep.Core;

namespace Deep.Api.Controllers;

[ApiController]
[Route("api/admin")]
public class AdminController : ControllerBase
{
    private readonly AdminService _admin;
    public AdminController(AdminService admin) { _admin = admin; }

    [HttpDelete("users/{id}")]
    [AllowAnonymous]
    public IActionResult DeleteUser(int id) => Ok(_admin.DeleteUser(id));

    [HttpGet("status")]
    public IActionResult Status() => Ok("ok");
}
