var safeName = Path.GetFileName(storedFileName);
var content = File.ReadAllText(Path.Combine(root, safeName));
