import os

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from .config import DATABASE, SECRET_KEY
    from .database.database import get_connection, init_db
except ImportError:
    from config import DATABASE, SECRET_KEY
    from database.database import get_connection, init_db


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
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return render_template("index.html")

    @app.route("/cadastro", methods=["GET", "POST"])
    def cadastro():
        if request.method == "POST":
            nome = request.form.get("nome", "").strip()
            email = request.form.get("email", "").strip().lower()
            senha = request.form.get("senha", "")

            if not nome or not email or not senha:
                flash("Preencha todos os campos.")
                return redirect(url_for("cadastro"))

            conn = get_connection(app)
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM usuarios WHERE email = ?", (email,))
            if cursor.fetchone():
                flash("Este e-mail já está cadastrado.")
                conn.close()
                return redirect(url_for("cadastro"))

            senha_hash = generate_password_hash(senha)
            cursor.execute(
                "INSERT INTO usuarios (nome, email, senha) VALUES (?, ?, ?)",
                (nome, email, senha_hash),
            )
            conn.commit()
            conn.close()

            flash("Cadastro realizado com sucesso! Faça login.")
            return redirect(url_for("login"))

        return render_template("cadastro.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            senha = request.form.get("senha", "")

            conn = get_connection(app)
            cursor = conn.cursor()
            cursor.execute("SELECT id, nome, senha FROM usuarios WHERE email = ?", (email,))
            usuario = cursor.fetchone()
            conn.close()

            if usuario and check_password_hash(usuario[2], senha):
                session["user_id"] = usuario[0]
                session["user_name"] = usuario[1]
                flash("Login realizado com sucesso!")
                return redirect(url_for("dashboard"))

            flash("E-mail ou senha inválidos.")
            return redirect(url_for("login"))

        return render_template("login.html")

    @app.route("/dashboard")
    def dashboard():
        if "user_id" not in session:
            flash("Faça login para acessar o painel.")
            return redirect(url_for("login"))
        return render_template("dashboard.html", nome=session["user_name"])

    @app.route("/logout")
    def logout():
        session.clear()
        flash("Você saiu da conta.")
        return redirect(url_for("home"))

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
