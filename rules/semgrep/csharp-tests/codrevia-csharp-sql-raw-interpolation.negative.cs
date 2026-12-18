await _db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM Orders WHERE Id = {id}");
