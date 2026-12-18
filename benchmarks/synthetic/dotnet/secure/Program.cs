using System.Data.SqlClient;
using System.Text.Encodings.Web;

public static class SecureExample
{
    public static void Run(SqlConnection connection, string userId)
    {
        using var command = new SqlCommand("SELECT * FROM Users WHERE Id = @id", connection);
        command.Parameters.AddWithValue("@id", userId);
        command.ExecuteReader();
    }

    public static string Escape(string value) => HtmlEncoder.Default.Encode(value);
}
