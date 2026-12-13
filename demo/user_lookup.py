import sqlite3


def find_user(conn: sqlite3.Connection, name: str):
    # demo-only: deliberately vulnerable (SQL injection) to exercise TrustForge on a PR
    return conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()
