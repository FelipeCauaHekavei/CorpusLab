import base64
import hashlib
import hmac
import os
import re
import secrets
import smtplib
import sqlite3
import time
from email.message import EmailMessage
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import pyotp
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from .config import (
        DATABASE, SECRET_KEY, EMAIL_HOST, EMAIL_PORT, EMAIL_USERNAME,
        EMAIL_PASSWORD, EMAIL_FROM, EMAIL_USE_TLS, TWILIO_ACCOUNT_SID,
        TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER, FILE_ENCRYPTION_KEY,
        HOSPITAL_SYNC_TOKEN, ADMIN_EMAIL, ADMIN_USERNAME, ADMIN_BOOTSTRAP_PASSWORD,
    )
    from .database.database import get_connection, init_db, listar_usuarios
    from .clinical import clinical
except ImportError:
    from config import (
        DATABASE, SECRET_KEY, EMAIL_HOST, EMAIL_PORT, EMAIL_USERNAME,
        EMAIL_PASSWORD, EMAIL_FROM, EMAIL_USE_TLS, TWILIO_ACCOUNT_SID,
        TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER, FILE_ENCRYPTION_KEY,
        HOSPITAL_SYNC_TOKEN, ADMIN_EMAIL, ADMIN_USERNAME, ADMIN_BOOTSTRAP_PASSWORD,
    )
    from database.database import get_connection, init_db, listar_usuarios
    from clinical import clinical


def _send_email(app, destination, message):
    sender = app.config.get("EMAIL_SENDER")
    if sender:
        sender(destination, message)
        return

    host = app.config.get("EMAIL_HOST")
    if not host:
        raise RuntimeError("Provedor de e-mail não configurado")
    email = EmailMessage()
    email["Subject"] = "Código de segurança CorpusLab"
    email["From"] = app.config.get("EMAIL_FROM", app.config.get("EMAIL_USERNAME", ""))
    email["To"] = destination
    email.set_content(message)
    with smtplib.SMTP(host, app.config.get("EMAIL_PORT", 587), timeout=10) as smtp:
        if app.config.get("EMAIL_USE_TLS", True):
            smtp.starttls()
        username = app.config.get("EMAIL_USERNAME")
        if username:
            smtp.login(username, app.config.get("EMAIL_PASSWORD", ""))
        smtp.send_message(email)


def _send_sms(app, destination, message):
    sender = app.config.get("SMS_SENDER")
    if sender:
        sender(destination, message)
        return

    account_sid = app.config.get("TWILIO_ACCOUNT_SID")
    auth_token = app.config.get("TWILIO_AUTH_TOKEN")
    from_number = app.config.get("TWILIO_FROM_NUMBER")
    if not all((account_sid, auth_token, from_number)):
        raise RuntimeError("Provedor de SMS não configurado")
    endpoint = f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json"
    payload = urlencode({"To": destination, "From": from_number, "Body": message}).encode()
    credentials = base64.b64encode(f"{account_sid}:{auth_token}".encode()).decode()
    req = Request(endpoint, data=payload, headers={"Authorization": f"Basic {credentials}"})
    with urlopen(req, timeout=10):
        pass


def _send_code(app, channel, destination, code):
    message = f"Seu código CorpusLab é {code}. Ele expira em 10 minutos."
    if channel == "sms":
        _send_sms(app, destination, message)
    else:
        _send_email(app, destination, message)


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=SECRET_KEY,
        DATABASE=DATABASE,
        EMAIL_HOST=EMAIL_HOST,
        EMAIL_PORT=EMAIL_PORT,
        EMAIL_USERNAME=EMAIL_USERNAME,
        EMAIL_PASSWORD=EMAIL_PASSWORD,
        EMAIL_FROM=EMAIL_FROM,
        EMAIL_USE_TLS=EMAIL_USE_TLS,
        TWILIO_ACCOUNT_SID=TWILIO_ACCOUNT_SID,
        TWILIO_AUTH_TOKEN=TWILIO_AUTH_TOKEN,
        TWILIO_FROM_NUMBER=TWILIO_FROM_NUMBER,
        FILE_ENCRYPTION_KEY=FILE_ENCRYPTION_KEY,
        HOSPITAL_SYNC_TOKEN=HOSPITAL_SYNC_TOKEN,
        ADMIN_EMAIL=ADMIN_EMAIL,
        ADMIN_USERNAME=ADMIN_USERNAME,
        ADMIN_BOOTSTRAP_PASSWORD=ADMIN_BOOTSTRAP_PASSWORD,
        MAX_CONTENT_LENGTH=22 * 1024 * 1024,
    )
    if test_config is not None:
        app.config.update(test_config)
    init_db(app)
    if app.config.get("ADMIN_BOOTSTRAP_PASSWORD"):
        conn = get_connection(app)
        administrator = conn.execute(
            "SELECT id FROM usuarios WHERE lower(email) = lower(?)",
            (app.config["ADMIN_EMAIL"],),
        ).fetchone()
        if administrator:
            conn.execute("UPDATE usuarios SET tipo_conta = 'admin' WHERE id = ?", (administrator[0],))
        else:
            try:
                conn.execute(
                    "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) VALUES (?, ?, ?, ?, 'admin')",
                    (
                        "Administrador",
                        app.config["ADMIN_USERNAME"],
                        app.config["ADMIN_EMAIL"],
                        generate_password_hash(app.config["ADMIN_BOOTSTRAP_PASSWORD"]),
                    ),
                )
            except sqlite3.IntegrityError as erro:
                conn.close()
                raise RuntimeError("Não foi possível provisionar o administrador; confira o usuário configurado.") from erro
        conn.commit()
        conn.close()
    app.register_blueprint(clinical)

    def csrf_token():
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def proteger_csrf():
        if app.testing or request.method in {"GET", "HEAD", "OPTIONS", "TRACE"}:
            return None
        if request.endpoint == "clinical.hospital_sync":
            return None
        esperado = session.get("_csrf_token")
        recebido = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not esperado or not recebido or not hmac.compare_digest(esperado, recebido):
            abort(400)
        return None

    @app.before_request
    def validar_conta_ativa():
        usuario_id = session.get("user_id")
        if usuario_id:
            conn = get_connection(app)
            conta = conn.execute("SELECT ativo FROM usuarios WHERE id = ?", (usuario_id,)).fetchone()
            conn.close()
            if not conta or not conta[0]:
                session.clear()
                flash("Esta conta está suspensa.")
                return redirect(url_for("login"))

    def concluir_login(usuario):
        session.clear()
        session["user_id"] = usuario[0]
        session["user_name"] = usuario[1]
        role = usuario[3] if len(usuario) > 3 else "paciente"
        if role == "admin":
            return redirect(url_for("admin"))
        if role == "responsavel":
            return redirect(url_for("clinical.family_dashboard"))
        if role == "profissional":
            return redirect(url_for("clinical.professional_dashboard"))
        return redirect(url_for("dashboard"))

    @app.route("/")
    def home():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    @app.route("/cadastro", methods=["GET", "POST"])
    def cadastro():
        if request.method == "POST":
            nome = request.form.get("nome", "").strip()
            email = request.form.get("email", "").strip().lower()
            senha = request.form.get("senha", "")
            telefone = request.form.get("telefone", "").strip() or None
            tipo_conta = request.form.get("tipo_conta", "paciente")
            username = request.form.get("username", "").strip().lower()
            if not username:
                username = re.sub(r"[^a-z0-9_.-]", "", email.partition("@")[0])[:32]
            data_nascimento = request.form.get("data_nascimento", "").strip() or None
            paciente_id = request.form.get("paciente_id", "").strip()
            parentesco = request.form.get("parentesco", "").strip() or None

            if tipo_conta not in ("paciente", "responsavel"):
                flash("Selecione um tipo de cadastro válido.")
                return redirect(url_for("cadastro"))
            if email in {"admin@exemplo.com", app.config["ADMIN_EMAIL"].lower()}:
                flash("Este e-mail é reservado para a administração.")
                return redirect(url_for("cadastro"))
            if not nome or not email or not senha or not username:
                flash("Preencha todos os campos obrigatórios.")
                return redirect(url_for("cadastro"))
            if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
                flash("O usuário deve ter de 3 a 32 caracteres: letras, números, ponto, hífen ou sublinhado.")
                return redirect(url_for("cadastro"))

            conn = get_connection(app)
            try:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO usuarios (nome, email, senha, username, telefone, tipo_conta) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (nome, email, generate_password_hash(senha), username, telefone, tipo_conta),
                )
                usuario_id = cursor.lastrowid
                if tipo_conta == "paciente":
                    cursor.execute(
                        "INSERT INTO pacientes (usuario_id, data_nascimento) VALUES (?, ?)",
                        (usuario_id, data_nascimento),
                    )
                else:
                    cursor.execute("INSERT INTO responsaveis (usuario_id) VALUES (?)", (usuario_id,))
                    if paciente_id:
                        if not paciente_id.isdigit():
                            raise ValueError("Identificador de paciente inválido")
                        cursor.execute(
                            "INSERT INTO paciente_responsavel (paciente_id, responsavel_id, parentesco) "
                            "SELECT ?, id, ? FROM responsaveis WHERE usuario_id = ?",
                            (int(paciente_id), parentesco, usuario_id),
                        )
                        if cursor.rowcount == 0:
                            raise ValueError("Paciente não encontrado")
                cursor.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'cadastro.criado', ?, ?)",
                    (usuario_id, f'{{"tipo_conta": "{tipo_conta}"}}', request.remote_addr),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                conn.rollback()
                flash("Este e-mail ou nome de usuário já está cadastrado.")
                return redirect(url_for("cadastro"))
            except ValueError as erro:
                conn.rollback()
                flash(str(erro))
                return redirect(url_for("cadastro"))
            finally:
                conn.close()

            flash("Cadastro realizado com sucesso! Faça login.")
            return redirect(url_for("login"))
        return render_template("cadastro.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            identificador = request.form.get("username", request.form.get("email", "")).strip().lower()
            senha = request.form.get("senha", "")
            agora = int(time.time())
            chave_bloqueio = hashlib.sha256(
                f"{identificador}:{request.remote_addr or 'unknown'}".encode()
            ).hexdigest()
            conn = get_connection(app)
            bloqueio = conn.execute(
                "SELECT tentativas, bloqueado_ate FROM bloqueios_login WHERE chave = ?",
                (chave_bloqueio,),
            ).fetchone()
            if bloqueio and bloqueio[1] and bloqueio[1] > agora:
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (NULL, 'login.bloqueado', '{}', ?)",
                    (request.remote_addr,),
                )
                conn.commit()
                conn.close()
                flash("Muitas tentativas inválidas. Aguarde 15 minutos para tentar novamente.")
                return redirect(url_for("login"))
            usuario = conn.execute(
                "SELECT id, nome, email, senha, totp_secret, totp_ativo, tipo_conta, ativo "
                "FROM usuarios WHERE username = ? OR email = ?",
                (identificador, identificador),
            ).fetchone()
            if usuario and usuario[7] and check_password_hash(usuario[3], senha):
                conn.execute("DELETE FROM bloqueios_login WHERE chave = ?", (chave_bloqueio,))
                conn.execute("UPDATE usuarios SET tentativas_login = 0, bloqueado_ate = NULL WHERE id = ?", (usuario[0],))
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'login.senha_validada', '{}', ?)",
                    (usuario[0], request.remote_addr),
                )
                conn.commit()
                conn.close()
                if usuario[5]:
                    session.clear()
                    session["pending_2fa_user_id"] = usuario[0]
                    return redirect(url_for("verificar_2fa"))
                return concluir_login((usuario[0], usuario[1], usuario[2], usuario[6]))
            tentativas = 0 if bloqueio and bloqueio[1] and bloqueio[1] <= agora else (bloqueio[0] if bloqueio else 0)
            tentativas += 1
            bloqueado_ate = agora + 900 if tentativas >= 5 else None
            conn.execute(
                """INSERT INTO bloqueios_login (chave, tentativas, bloqueado_ate) VALUES (?, ?, ?)
                   ON CONFLICT(chave) DO UPDATE SET tentativas = excluded.tentativas,
                       bloqueado_ate = excluded.bloqueado_ate""",
                (chave_bloqueio, tentativas, bloqueado_ate),
            )
            if usuario:
                conn.execute(
                    "UPDATE usuarios SET tentativas_login = ?, bloqueado_ate = ? WHERE id = ?",
                    (tentativas, bloqueado_ate, usuario[0]),
                )
            conn.execute(
                "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'login.falha', ?, ?)",
                (usuario[0] if usuario else None, f'{{"tentativas": {tentativas}}}', request.remote_addr),
            )
            conn.commit()
            conn.close()
            if bloqueado_ate:
                flash("Muitas tentativas inválidas. Aguarde 15 minutos para tentar novamente.")
            else:
                flash("Usuário ou senha inválidos.")
            return redirect(url_for("login"))
        return render_template("login.html")

    @app.route("/verificar-2fa", methods=["GET", "POST"])
    def verificar_2fa():
        usuario_id = session.get("pending_2fa_user_id")
        if not usuario_id:
            return redirect(url_for("login"))
        if request.method == "POST":
            codigo = request.form.get("codigo", "").replace(" ", "")
            conn = get_connection(app)
            usuario = conn.execute(
                "SELECT id, nome, email, totp_secret, tipo_conta FROM usuarios WHERE id = ? AND totp_ativo = 1 AND ativo = 1",
                (usuario_id,),
            ).fetchone()
            if usuario and pyotp.TOTP(usuario[3]).verify(codigo, valid_window=1):
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'login.2fa_aprovado', '{}', ?)",
                    (usuario[0], request.remote_addr),
                )
                conn.commit()
                conn.close()
                session.pop("pending_2fa_user_id", None)
                return concluir_login(usuario[:3] + (usuario[4],))
            if usuario:
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'login.2fa_falha', '{}', ?)",
                    (usuario[0], request.remote_addr),
                )
                conn.commit()
            conn.close()
            flash("Código de autenticação inválido.")
        return render_template("verificar_2fa.html")

    @app.route("/seguranca/2fa", methods=["GET", "POST"])
    def configurar_2fa():
        usuario_id = session.get("user_id")
        if not usuario_id:
            flash("Faça login para configurar a autenticação em dois fatores.")
            return redirect(url_for("login"))
        conn = get_connection(app)
        usuario = conn.execute(
            "SELECT nome, email, totp_secret, totp_ativo FROM usuarios WHERE id = ?",
            (usuario_id,),
        ).fetchone()
        if not usuario:
            conn.close()
            session.clear()
            return redirect(url_for("login"))
        secret = usuario[2] or pyotp.random_base32()
        if not usuario[2]:
            conn.execute("UPDATE usuarios SET totp_secret = ? WHERE id = ?", (secret, usuario_id))
            conn.commit()
        if request.method == "POST":
            codigo = request.form.get("codigo", "").replace(" ", "")
            if pyotp.TOTP(secret).verify(codigo, valid_window=1):
                conn.execute("UPDATE usuarios SET totp_ativo = 1 WHERE id = ?", (usuario_id,))
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'seguranca.2fa_ativada', '{}', ?)",
                    (usuario_id, request.remote_addr),
                )
                conn.commit()
                conn.close()
                flash("Autenticação em dois fatores ativada.")
                return redirect(url_for("dashboard"))
            flash("Código inválido. Confira o aplicativo autenticador e tente novamente.")
        conn.close()
        uri = pyotp.TOTP(secret).provisioning_uri(name=usuario[1], issuer_name="CorpusLab")
        return render_template("configurar_2fa.html", secret=secret, uri=uri, ativo=bool(usuario[3]))

    @app.route("/recuperar-senha", methods=["GET", "POST"])
    def recuperar_senha():
        if request.method == "POST":
            identificador = request.form.get("identificador", "").strip().lower()
            canal = request.form.get("canal", "email")
            conn = get_connection(app)
            usuario = conn.execute(
                "SELECT id, email, telefone FROM usuarios "
                "WHERE email = ? OR username = ? OR telefone = ?",
                (identificador, identificador, identificador),
            ).fetchone()
            if usuario and canal in ("email", "sms"):
                destino = usuario[1] if canal == "email" else usuario[2]
                if destino:
                    codigo = f"{secrets.randbelow(1_000_000):06d}"
                    conn.execute(
                        "INSERT OR REPLACE INTO codigos_recuperacao (usuario_id, codigo_hash, expira_em) "
                        "VALUES (?, ?, ?)",
                        (usuario[0], generate_password_hash(codigo), int(time.time()) + 600),
                    )
                    conn.commit()
                    try:
                        _send_code(app, canal, destino, codigo)
                    except Exception:
                        app.logger.exception("Falha ao enviar código de recuperação por %s", canal)
                        conn.execute("DELETE FROM codigos_recuperacao WHERE usuario_id = ?", (usuario[0],))
                        conn.commit()
            conn.close()
            flash("Se os dados corresponderem a uma conta e o canal estiver configurado, enviaremos um código.")
            return redirect(url_for("redefinir_senha"))
        return render_template("recuperar_senha.html")

    @app.route("/redefinir-senha", methods=["GET", "POST"])
    def redefinir_senha():
        if request.method == "POST":
            identificador = request.form.get("identificador", "").strip().lower()
            codigo = request.form.get("codigo", "").strip()
            senha = request.form.get("senha", "")
            conn = get_connection(app)
            registro = conn.execute(
                "SELECT u.id, c.codigo_hash, c.expira_em, c.tentativas FROM usuarios u "
                "JOIN codigos_recuperacao c ON c.usuario_id = u.id "
                "WHERE u.email = ? OR u.username = ? OR u.telefone = ?",
                (identificador, identificador, identificador),
            ).fetchone()
            if (registro and registro[2] >= int(time.time()) and registro[3] < 5 and senha
                    and check_password_hash(registro[1], codigo)):
                conn.execute("UPDATE usuarios SET senha = ? WHERE id = ?", (generate_password_hash(senha), registro[0]))
                conn.execute("DELETE FROM codigos_recuperacao WHERE usuario_id = ?", (registro[0],))
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'senha.redefinida', '{}', ?)",
                    (registro[0], request.remote_addr),
                )
                conn.commit()
                conn.close()
                flash("Senha redefinida. Entre com sua nova senha.")
                return redirect(url_for("login"))
            if registro and registro[2] >= int(time.time()) and registro[3] < 5:
                conn.execute(
                    "UPDATE codigos_recuperacao SET tentativas = tentativas + 1 WHERE usuario_id = ?",
                    (registro[0],),
                )
                conn.commit()
            conn.close()
            flash("Código inválido ou expirado. Solicite um novo código.")
        return render_template("redefinir_senha.html")

    @app.route("/dashboard")
    def dashboard():
        if "user_id" not in session:
            flash("Faça login para acessar o painel.")
            return redirect(url_for("login"))
        conn = get_connection(app)
        conta = conn.execute("SELECT tipo_conta, totp_ativo FROM usuarios WHERE id = ?", (session["user_id"],)).fetchone()
        conn.close()
        if conta[0] == "admin":
            return redirect(url_for("admin"))
        if conta[0] == "responsavel":
            return redirect(url_for("clinical.family_dashboard"))
        if conta[0] == "profissional":
            return redirect(url_for("clinical.professional_dashboard"))
        if conta[0] == "paciente":
            return render_template(
                "dashboard_paciente.html",
                nome=session["user_name"],
                totp_ativo=bool(conta[1]),
            )
        return render_template("dashboard.html", nome=session["user_name"], tipo_conta=conta[0], totp_ativo=bool(conta[1]))

    @app.route("/admin")
    def admin():
        if "user_id" not in session:
            flash("Faça login para acessar a área administrativa.")
            return redirect(url_for("login"))
        conn = get_connection(app)
        usuario = conn.execute("SELECT tipo_conta FROM usuarios WHERE id = ?", (session["user_id"],)).fetchone()
        conn.close()
        if not usuario or usuario[0] != "admin":
            flash("Você não tem permissão para acessar esta área.")
            return redirect(url_for("dashboard"))
        return render_template("admin.html", usuarios=listar_usuarios(app))

    @app.route("/logout")
    def logout():
        session.clear()
        flash("Você saiu da conta.")
        return redirect(url_for("home"))

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)