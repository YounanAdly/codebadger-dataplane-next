using Microsoft.EntityFrameworkCore;

namespace Deep.Core;

public class OrderRepository
{
    private readonly AppDbContext _db;
    public OrderRepository(AppDbContext db) { _db = db; }

    public Task SaveRawAsync(OrderDto dto)
    {
        var sql = "INSERT INTO Orders (CustomerId, Notes) VALUES ('" + dto.CustomerId + "', '" + dto.Notes + "')";
        return _db.Database.ExecuteSqlRawAsync(sql);
    }

    public Task<List<OrderDto>> FindByCustomerAsync(int customerId)
    {
        return _db.Orders.Where(o => o.CustomerId == customerId).ToListAsync();
    }

    public Task<int> FindSafeAsync(string customerId)
    {
        return _db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM Orders WHERE CustomerId = {customerId}");
    }
}
