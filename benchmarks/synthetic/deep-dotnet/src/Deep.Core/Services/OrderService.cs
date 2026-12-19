namespace Deep.Core;

public class OrderService : IOrderService
{
    private readonly OrderRepository _repository;
    public OrderService(OrderRepository repository) { _repository = repository; }

    public Task CreateAsync(OrderDto dto) => _repository.SaveRawAsync(dto);

    public Task<List<OrderDto>> FindByCustomerAsync(int customerId) => _repository.FindByCustomerAsync(customerId);
}
