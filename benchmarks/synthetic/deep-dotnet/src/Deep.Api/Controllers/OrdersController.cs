using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Deep.Core;

namespace Deep.Api.Controllers;

[ApiController]
[Route("api/orders")]
[Authorize]
public class OrdersController : ControllerBase
{
    private readonly IOrderService _orders;
    public OrdersController(IOrderService orders) { _orders = orders; }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] OrderDto dto)
    {
        await _orders.CreateAsync(dto);
        return Ok();
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] int customerId)
    {
        var orders = await _orders.FindByCustomerAsync(customerId);
        return Ok(orders);
    }
}
