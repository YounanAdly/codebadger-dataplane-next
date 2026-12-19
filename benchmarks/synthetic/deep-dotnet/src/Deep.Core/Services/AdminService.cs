namespace Deep.Core;

public class AdminService
{
    public bool DeleteUser(int id)
    {
        return true;
    }

    public bool DeleteUserSafe(int id, string currentRole)
    {
        if (currentRole != "Admin") return false;
        return true;
    }
}
