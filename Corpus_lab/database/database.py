import os
import sqlite3


def get_database_path(app=None):
    if app is not None:
        database = app.config.get("DATABASE")
        if database and os.path.isabs(database):
            return database
        if database:
            return os.path.join(app.root_path, database)

    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "database.db")


def get_connection(app=None):
    db_path = get_database_path(app)
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    return sqlite3.connect(db_path)


def init_db(app=None):
    conn = get_connection(app)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            senha TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()