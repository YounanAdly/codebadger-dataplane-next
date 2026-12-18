import subprocess


def run_user_command(arguments: list[str]) -> int:
    completed = subprocess.run(arguments, shell=False, check=True)
    return completed.returncode


def load_user(cursor, user_id: str):
    return cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
