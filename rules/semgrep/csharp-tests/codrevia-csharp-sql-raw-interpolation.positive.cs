await _db.Database.ExecuteSqlRawAsync($"DELETE FROM Orders WHERE Id = {id}");
