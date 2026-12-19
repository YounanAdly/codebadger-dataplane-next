using Microsoft.EntityFrameworkCore;

namespace Deep.Core;

public class AppDbContext : DbContext
{
    public DbSet<OrderDto> Orders => Set<OrderDto>();
    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<OrderDto>().HasQueryFilter(o => o.CustomerId == "current");
    }
}
