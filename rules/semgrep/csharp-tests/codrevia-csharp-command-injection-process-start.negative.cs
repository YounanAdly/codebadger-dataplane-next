Process.Start(new ProcessStartInfo("git") { UseShellExecute = false, ArgumentList = { "status" } });
