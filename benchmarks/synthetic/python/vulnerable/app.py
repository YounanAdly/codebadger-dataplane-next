import subprocess


def run_user_command(command: str) -> int:
    process = subprocess.Popen(command, shell=True)
    return process.wait()


def load_user(cursor, user_id: str):
    query = "SELECT * FROM users WHERE id = %s" % user_id
    return cursor.execute(query)
