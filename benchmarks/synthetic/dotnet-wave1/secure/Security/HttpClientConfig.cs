public static class HttpClientConfig
{
    public static HttpClient Build()
    {
        var handler = new HttpClientHandler();
        return new HttpClient(handler);
    }
}
