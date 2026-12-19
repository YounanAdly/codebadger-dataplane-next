using System.Diagnostics;

namespace Deep.Core;

public class DiagnosticsService
{
    public void RunCommand(string filter)
    {
        Process.Start("cmd.exe", $"/c echo {filter}");
    }
}
