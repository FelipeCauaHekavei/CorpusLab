import os

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .config import DATABASE, SECRET_KEY
from .database.database import get_connection, init_db


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=SECRET_KEY,
        DATABASE=DATABASE,
    )

    if test_config is not None:
        app.config.update(test_config)

    init_db(app)

@app.route("/")
def home():
    return render_template("index.html")

if __name__ == "__main__":

    app.run(host="0.0.0.0", port=5000, debug=True)