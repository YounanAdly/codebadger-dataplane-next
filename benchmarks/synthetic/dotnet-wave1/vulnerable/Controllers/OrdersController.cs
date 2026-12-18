using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public class OrdersController : ControllerBase
{
    private readonly AppDb _db;
    public OrdersController(AppDb db) { _db = db; }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] int customerId)
    {
        var orders = await _db.Orders.Where(o => o.CustomerId == customerId).ToListAsync();
        return Ok(orders);
    }

    [HttpDelete("{id}")]
    public async Task<IActionResult> Purge(int id)
    {
        await _db.Database.ExecuteSqlRawAsync($"DELETE FROM Orders WHERE Id = {id}");
        return NoContent();
    }

    [HttpDelete("customer/{customerId}")]
    [AllowAnonymous]
    public IActionResult DeleteCustomer(int customerId) => Ok();
}
