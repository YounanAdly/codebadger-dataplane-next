using System.Data.SqlClient;

public static class VulnerableExample
{
    public static void Run(SqlConnection connection, string userId)
    {
        var command = new SqlCommand("SELECT * FROM Users WHERE Id = " + userId, connection);
        command.ExecuteReader();
    }
}
