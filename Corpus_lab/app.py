import os

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

# Importa as configurações e o banco de dados de forma compatível com execução direta e como pacote.
try:
    from .config import DATABASE, SECRET_KEY
    from .database.database import (
        adicionar_usuario,
        get_connection,
        init_db,
        listar_usuarios,
        remover_usuario,
        atualizar_usuario,
    )
except ImportError:
    from config import DATABASE, SECRET_KEY
    from database.database import (
        adicionar_usuario,
        get_connection,
        init_db,
        listar_usuarios,
        remover_usuario,
        atualizar_usuario,
    )


def create_app(test_config=None):
    """Cria a aplicação Flask e registra as rotas principais."""
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=SECRET_KEY,
        DATABASE=DATABASE,
    )

    if test_config is not None:
        app.config.update(test_config)

    # Garante que a tabela de usuários exista ao iniciar a aplicação.
    init_db(app)

    @app.route("/")
    def home():
        """Página inicial, redireciona para o painel se o usuário já estiver logado."""
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return render_template("index.html")

    @app.route("/cadastro", methods=["GET", "POST"])
    def cadastro():
        """Registra um novo usuário no banco de dados."""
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
        """Valida e autentica um usuário existente."""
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

                if usuario[1].lower() == "adm" or email == "admin@exemplo.com":
                    return redirect(url_for("admin"))

                return redirect(url_for("dashboard"))

            flash("E-mail ou senha inválidos.")
            return redirect(url_for("login"))

        return render_template("login.html")

    @app.route("/dashboard")
    def dashboard():
        """Exibe a área protegida do usuário após o login."""
        if "user_id" not in session:
            flash("Faça login para acessar o painel.")
            return redirect(url_for("login"))
        return render_template("dashboard.html", nome=session["user_name"])

    @app.route("/admin")
    def admin():
        """Mostra os usuários cadastrados no banco de dados apenas para um usuário autorizado."""
        if "user_id" not in session:
            flash("Faça login para acessar a área administrativa.")
            return redirect(url_for("login"))

        conn = get_connection(app)
        cursor = conn.cursor()
        cursor.execute("SELECT email FROM usuarios WHERE id = ?", (session["user_id"],))
        usuario = cursor.fetchone()
        conn.close()

        email_autorizado = "admin@exemplo.com"
        if not usuario or usuario[0] != email_autorizado:
            flash("Você não tem permissão para acessar esta área.")
            return redirect(url_for("dashboard"))

        usuarios = listar_usuarios()
        return render_template("admin.html", usuarios=usuarios)

    @app.route("/logout")
    def logout():
        """Encerra a sessão atual do usuário."""
        session.clear()
        flash("Você saiu da conta.")
        return redirect(url_for("home"))

    return app


# Cria a instância principal da aplicação para o Flask rodar corretamente.
app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
