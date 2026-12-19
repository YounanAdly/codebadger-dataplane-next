namespace Deep.Core;

public interface IOrderService
{
    Task CreateAsync(OrderDto dto);
    Task<List<OrderDto>> FindByCustomerAsync(int customerId);
}
