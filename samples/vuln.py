import sqlite3, subprocess, hashlib

def get_user(conn, name):
    return conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()

def run(cmd):
    return subprocess.run(cmd, shell=True)

def digest(b):
    return hashlib.md5(b).hexdigest()
