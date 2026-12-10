"""Inicializa a aplicação Flask e reúne os fluxos de conta e autenticação."""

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
from email_validator import EmailNotValidError, validate_email
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from .config import (
        DATABASE, SECRET_KEY, EMAIL_HOST, EMAIL_PORT, EMAIL_USERNAME,
        EMAIL_PASSWORD, EMAIL_FROM, EMAIL_USE_TLS, TWILIO_ACCOUNT_SID,
        TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER, FILE_ENCRYPTION_KEY,
        HOSPITAL_SYNC_TOKEN, ADMIN_EMAIL, ADMIN_USERNAME, ADMIN_BOOTSTRAP_PASSWORD,
        CPF_VALIDATION_REQUIRED,
    )
    from .database.database import get_connection, init_db
    from .database.models import Autenticacao2FA, Usuario
    from .clinical import _decrypt_clinical_text, _issue_family_code, clinical
    from .cpf import is_valid_cpf, normalize_cpf
except ImportError:
    from config import (
        DATABASE, SECRET_KEY, EMAIL_HOST, EMAIL_PORT, EMAIL_USERNAME,
        EMAIL_PASSWORD, EMAIL_FROM, EMAIL_USE_TLS, TWILIO_ACCOUNT_SID,
        TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER, FILE_ENCRYPTION_KEY,
        HOSPITAL_SYNC_TOKEN, ADMIN_EMAIL, ADMIN_USERNAME, ADMIN_BOOTSTRAP_PASSWORD,
        CPF_VALIDATION_REQUIRED,
    )
    from database.database import get_connection, init_db
    from database.models import Autenticacao2FA, Usuario
    from clinical import _decrypt_clinical_text, _issue_family_code, clinical
    from cpf import is_valid_cpf, normalize_cpf


def _send_email(app, destination, message):
    sender = app.config.get("EMAIL_SENDER")
    if sender:
        sender(destination, message)
        return

    host = app.config.get("EMAIL_HOST")
    if not host:
        raise RuntimeError("Provedor de e-mail não configurado")
    port = app.config.get("EMAIL_PORT", 587)
    email = EmailMessage()
    email["Subject"] = "Código de segurança CorpusLab"
    email["From"] = app.config.get("EMAIL_FROM") or app.config.get("EMAIL_USERNAME") or ""
    email["To"] = destination
    email.set_content(message)
    smtp_class = smtplib.SMTP_SSL if port == 465 else smtplib.SMTP
    with smtp_class(host, port, timeout=10) as smtp:
        if port != 465 and app.config.get("EMAIL_USE_TLS", True):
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


def _issue_2fa_code(app, user_id, channel):
    conn = get_connection(app)
    user = conn.execute(
        "SELECT nome, email, telefone FROM usuarios WHERE id = ? AND ativo = 1", (user_id,)
    ).fetchone()
    destination = user[1] if user and channel == "email" else user[2] if user else None
    if not destination:
        conn.close()
        return False
    recipient = Usuario(user_id, user[0], user[1], "", telefone=user[2])
    challenge = Autenticacao2FA()
    generated_codes = []
    challenge.enviar_codigo(recipient, lambda _recipient, code: generated_codes.append(code))
    code = generated_codes[0]
    # O banco guarda somente o hash; o código em texto puro segue pelo canal escolhido.
    conn.execute(
        "INSERT OR REPLACE INTO codigos_2fa (usuario_id, codigo_hash, canal, expira_em, tentativas) "
        "VALUES (?, ?, ?, ?, 0)",
        (user_id, generate_password_hash(code), channel, int(challenge.data_validade.timestamp()),),
    )
    conn.commit()
    conn.close()
    try:
        _send_code(app, channel, destination, code)
    except Exception:
        app.logger.exception("Falha ao enviar o código de autenticação por %s", channel)
        conn = get_connection(app)
        conn.execute("DELETE FROM codigos_2fa WHERE usuario_id = ?", (user_id,))
        conn.commit()
        conn.close()
        return False
    return True


def _verify_2fa_code(conn, user_id, code):
    challenge = conn.execute(
        "SELECT codigo_hash, expira_em, tentativas FROM codigos_2fa WHERE usuario_id = ?",
        (user_id,),
    ).fetchone()
    if not challenge or challenge[1] < int(time.time()) or challenge[2] >= 5:
        conn.execute("DELETE FROM codigos_2fa WHERE usuario_id = ?", (user_id,))
        return False
    if check_password_hash(challenge[0], code):
        conn.execute("DELETE FROM codigos_2fa WHERE usuario_id = ?", (user_id,))
        return True
    conn.execute("UPDATE codigos_2fa SET tentativas = tentativas + 1 WHERE usuario_id = ?", (user_id,))
    return False


def create_app(test_config=None):
    """Cria e configura uma instância Flask, permitindo configuração isolada em testes."""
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
        CPF_VALIDATION_REQUIRED=CPF_VALIDATION_REQUIRED,
        ADMIN_EMAIL=ADMIN_EMAIL,
        ADMIN_USERNAME=ADMIN_USERNAME,
        ADMIN_BOOTSTRAP_PASSWORD=ADMIN_BOOTSTRAP_PASSWORD,
        MAX_CONTENT_LENGTH=22 * 1024 * 1024,
        EMAIL_VERIFICATION_REQUIRED=True,
    )
    if test_config is not None:
        app.config.update(test_config)
    if app.testing and "CPF_VALIDATION_REQUIRED" not in (test_config or {}):
        app.config["CPF_VALIDATION_REQUIRED"] = False
    if app.testing:
        app.config.update(
            EMAIL_HOST=None,
            EMAIL_USERNAME=None,
            EMAIL_PASSWORD=None,
            EMAIL_FROM=None,
        )
    init_db(app)
    if app.config.get("ADMIN_BOOTSTRAP_PASSWORD"):
        conn = get_connection(app)
        principal = conn.execute(
            "SELECT email_principal FROM configuracao_admin WHERE id = 1"
        ).fetchone()
        admin_email = principal[0] if principal else app.config["ADMIN_EMAIL"]
        administrator = conn.execute(
            "SELECT id FROM usuarios WHERE lower(email) = lower(?)",
            (admin_email,),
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
                        admin_email,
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
        # A API hospitalar usa autenticação Bearer; as rotas do navegador usam token CSRF.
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
            return redirect(url_for("clinical.exam_list"))
        if role == "profissional":
            return redirect(url_for("clinical.professional_dashboard"))
        return redirect(url_for("dashboard"))

    def persistir_cadastro(conn, dados):
        cursor = conn.execute(
            "INSERT INTO usuarios (nome, email, senha, username, cpf, telefone, tipo_conta) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (dados["nome"], dados["email"], dados["senha_hash"], dados["username"],
             dados["cpf"], dados["telefone"], dados["tipo_conta"]),
        )
        usuario_id = cursor.lastrowid
        if dados["tipo_conta"] == "paciente":
            conn.execute(
                "INSERT INTO pacientes (usuario_id, data_nascimento) VALUES (?, ?)",
                (usuario_id, dados["data_nascimento"]),
            )
            family_code = _issue_family_code(conn, usuario_id)
        elif dados["tipo_conta"] == "responsavel":
            conn.execute(
                "INSERT INTO responsaveis (usuario_id) VALUES (?)",
                (usuario_id,),
            )
            family_code = None
        else:
            raise ValueError("Selecione um tipo de cadastro válido.")
        conn.execute(
            "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'cadastro.criado', ?, ?)",
            (usuario_id, f'{{"tipo_conta": "{dados["tipo_conta"]}"}}', request.remote_addr),
        )
        return family_code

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
            cpf = normalize_cpf(request.form.get("cpf", ""))
            telefone = request.form.get("telefone", "").strip() or None
            tipo_conta = request.form.get("tipo_conta", "paciente")
            username = request.form.get("username", "").strip().lower()
            if not username:
                username = re.sub(r"[^a-z0-9_.-]", "", email.partition("@")[0])[:32]
            data_nascimento = request.form.get("data_nascimento", "").strip() or None
            paciente_id = request.form.get("paciente_id", "").strip()
            parentesco = request.form.get("parentesco", "").strip() or None

            if tipo_conta not in {"paciente", "responsavel"}:
                flash("Selecione um tipo de cadastro válido.")
                return redirect(url_for("cadastro"))
            try:
                email = validate_email(email, check_deliverability=False).normalized.lower()
            except EmailNotValidError:
                flash("Informe um endereço de e-mail válido.")
                return redirect(url_for("cadastro"))
            if email == "admin@exemplo.com":
                flash("Este e-mail é reservado para a administração.")
                return redirect(url_for("cadastro"))
            if not nome or not email or not senha or not username:
                flash("Preencha todos os campos obrigatórios.")
                return redirect(url_for("cadastro"))
            if app.config["CPF_VALIDATION_REQUIRED"] and not is_valid_cpf(cpf):
                flash("Informe um CPF válido.")
                return redirect(url_for("cadastro"))
            if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
                flash("O usuário deve ter de 3 a 32 caracteres: letras, números, ponto, hífen ou sublinhado.")
                return redirect(url_for("cadastro"))

            conn = get_connection(app)
            try:
                conn.execute(
                    "DELETE FROM verificacoes_email WHERE expira_em <= ? OR tentativas >= 5",
                    (int(time.time()),),
                )
                principal = conn.execute(
                    "SELECT email_principal FROM configuracao_admin WHERE id = 1"
                ).fetchone()
                if principal and email == principal[0].lower():
                    conn.close()
                    flash("Este e-mail é reservado para a administração.")
                    return redirect(url_for("cadastro"))
                existing = conn.execute(
                    "SELECT 1 FROM usuarios WHERE lower(email) = ? OR username = ? OR cpf = ?",
                    (email, username, cpf),
                ).fetchone()
                if existing:
                    conn.close()
                    flash("Este e-mail, nome de usuário ou CPF já está cadastrado.")
                    return redirect(url_for("cadastro"))
                password_hash = generate_password_hash(senha)
                if not app.config["EMAIL_VERIFICATION_REQUIRED"]:
                    family_code = persistir_cadastro(conn, {
                        "nome": nome, "email": email, "senha_hash": password_hash, "username": username,
                        "cpf": cpf,
                        "telefone": telefone, "tipo_conta": tipo_conta, "data_nascimento": data_nascimento,
                        "paciente_id": paciente_id, "parentesco": parentesco,
                    })
                    conn.commit()
                    conn.close()
                    if family_code:
                        flash(f"Cadastro realizado. Código familiar inicial (copie agora): {family_code}")
                    else:
                        flash("Cadastro realizado.")
                    flash("Faça login para continuar.")
                    return redirect(url_for("login"))

                codigo = f"{secrets.randbelow(1_000_000):06d}"
                conn.execute(
                    """INSERT INTO verificacoes_email
                       (email, username, cpf, nome, senha_hash, telefone, tipo_conta, data_nascimento,
                        paciente_id, parentesco, codigo_hash, expira_em, tentativas)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                       ON CONFLICT(email) DO UPDATE SET username = excluded.username, nome = excluded.nome,
                        senha_hash = excluded.senha_hash, cpf = excluded.cpf, telefone = excluded.telefone,
                        tipo_conta = excluded.tipo_conta, data_nascimento = excluded.data_nascimento,
                        paciente_id = excluded.paciente_id, parentesco = excluded.parentesco,
                        codigo_hash = excluded.codigo_hash, expira_em = excluded.expira_em, tentativas = 0""",
                    (email, username, cpf, nome, password_hash, telefone, tipo_conta, data_nascimento,
                     paciente_id or None, parentesco, generate_password_hash(codigo), int(time.time()) + 600),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                conn.rollback()
                conn.close()
                flash("Este e-mail, nome de usuário ou CPF já está cadastrado ou aguardando verificação.")
                return redirect(url_for("cadastro"))
            except ValueError as erro:
                conn.rollback()
                conn.close()
                flash(str(erro))
                return redirect(url_for("cadastro"))
            conn.close()
            try:
                _send_email(app, email, f"Seu código de confirmação CorpusLab é {codigo}. Ele expira em 10 minutos.")
            except Exception:
                app.logger.exception("Falha ao enviar código de confirmação de e-mail")
                conn = get_connection(app)
                conn.execute("DELETE FROM verificacoes_email WHERE email = ?", (email,))
                conn.commit()
                conn.close()
                flash("Não foi possível enviar o código. Verifique o e-mail e a configuração do provedor.")
                return redirect(url_for("cadastro"))
            flash("Enviamos um código de confirmação para seu e-mail.")
            return redirect(url_for("verificar_email", email=email))

        return render_template("cadastro.html")

    @app.route("/verificar-email", methods=["GET", "POST"])
    def verificar_email():
        email = request.form.get("email", "").strip().lower() if request.method == "POST" else request.args.get("email", "").strip().lower()
        if request.method == "POST":
            codigo = request.form.get("codigo", "").strip()
            conn = get_connection(app)
            pending = conn.execute(
                """SELECT email, username, cpf, nome, senha_hash, telefone, tipo_conta,
                          data_nascimento, paciente_id, parentesco, codigo_hash,
                          expira_em, tentativas
                   FROM verificacoes_email WHERE email = ?""",
                (email,),
            ).fetchone()
            if not pending:
                conn.close()
                flash("Não há cadastro aguardando confirmação para esse e-mail.")
                return redirect(url_for("cadastro"))
            if pending[11] < int(time.time()) or pending[12] >= 5:
                conn.execute("DELETE FROM verificacoes_email WHERE email = ?", (email,))
                conn.commit()
                conn.close()
                flash("O código expirou ou excedeu as tentativas. Faça o cadastro novamente.")
                return redirect(url_for("cadastro"))
            if not check_password_hash(pending[10], codigo):
                attempts = pending[12] + 1
                if attempts >= 5:
                    conn.execute("DELETE FROM verificacoes_email WHERE email = ?", (email,))
                    message = "Limite de tentativas atingido. Faça o cadastro novamente."
                else:
                    conn.execute("UPDATE verificacoes_email SET tentativas = ? WHERE email = ?", (attempts, email))
                    message = "Código inválido. Confira o e-mail e tente novamente."
                conn.commit()
                conn.close()
                flash(message)
                return redirect(url_for("verificar_email", email=email))
            dados = {
                "email": pending[0], "username": pending[1], "cpf": pending[2], "nome": pending[3],
                "senha_hash": pending[4], "telefone": pending[5], "tipo_conta": pending[6],
                "data_nascimento": pending[7], "paciente_id": pending[8] or "", "parentesco": pending[9],
            }
            try:
                family_code = persistir_cadastro(conn, dados)
                conn.execute("DELETE FROM verificacoes_email WHERE email = ?", (email,))
                conn.commit()
            except (sqlite3.IntegrityError, ValueError) as erro:
                conn.rollback()
                conn.close()
                flash(str(erro) if isinstance(erro, ValueError) else "Este e-mail, nome de usuário ou CPF já está cadastrado.")
                return redirect(url_for("cadastro"))
            conn.close()
            if family_code:
                flash(f"E-mail confirmado. Código familiar inicial (copie agora): {family_code}")
            else:
                flash("E-mail confirmado.")
            flash("Faça login para continuar.")
            return redirect(url_for("login"))
        return render_template("verificar_email.html", email=email)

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
            usuario = conn.execute(
                "SELECT id, nome, email, senha, totp_secret, totp_ativo, tipo_conta, ativo, two_factor_method, "
                "bloqueado_ate, tentativas_login FROM usuarios WHERE username = ? OR email = ?",
                (identificador, identificador),
            ).fetchone()
            if usuario and usuario[9] and usuario[9] > agora:
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip, risco) "
                    "VALUES (?, 'login.conta_bloqueada', '{}', ?, 'alto')",
                    (usuario[0], request.remote_addr),
                )
                conn.commit()
                conn.close()
                flash("Esta conta está bloqueada por excesso de tentativas. Aguarde 15 minutos.")
                return redirect(url_for("login"))
            bloqueio = conn.execute(
                "SELECT tentativas, bloqueado_ate FROM bloqueios_login WHERE chave = ?",
                (chave_bloqueio,),
            ).fetchone()
            if bloqueio and bloqueio[1] and bloqueio[1] > agora:
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip, risco) VALUES (NULL, 'login.bloqueado', '{}', ?, 'alto')",
                    (request.remote_addr,),
                )
                conn.commit()
                conn.close()
                flash("Muitas tentativas inválidas. Aguarde 15 minutos para tentar novamente.")
                return redirect(url_for("login"))
            domain_user = Usuario(
                usuario[0], usuario[1], usuario[2], usuario[3],
                tipo_conta=usuario[6], ativo=bool(usuario[7]),
            ) if usuario else None
            if domain_user and domain_user.login(senha):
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
                    session["pending_2fa_method"] = usuario[8]
                    if usuario[8] in {"email", "sms"}:
                        if not _issue_2fa_code(app, usuario[0], usuario[8]):
                            session.clear()
                            flash("Não foi possível enviar o código de autenticação. Verifique o canal configurado.")
                            return redirect(url_for("login"))
                    return redirect(url_for("verificar_2fa"))
                return concluir_login((usuario[0], usuario[1], usuario[2], usuario[6]))
            tentativas = 0 if bloqueio and bloqueio[1] and bloqueio[1] <= agora else (bloqueio[0] if bloqueio else 0)
            tentativas += 1
            bloqueado_ate = agora + 900 if tentativas >= 5 else None
            account_notice_email = None
            account_blocked_until = None
            conn.execute(
                """INSERT INTO bloqueios_login (chave, tentativas, bloqueado_ate) VALUES (?, ?, ?)
                   ON CONFLICT(chave) DO UPDATE SET tentativas = excluded.tentativas,
                       bloqueado_ate = excluded.bloqueado_ate""",
                (chave_bloqueio, tentativas, bloqueado_ate),
            )
            if usuario:
                account_attempts = 0 if usuario[9] and usuario[9] <= agora else (usuario[10] or 0)
                account_attempts += 1
                account_blocked_until = agora + 900 if account_attempts >= 5 else None
                conn.execute(
                    "UPDATE usuarios SET tentativas_login = ?, bloqueado_ate = ? WHERE id = ?",
                    (account_attempts, account_blocked_until, usuario[0]),
                )
                if account_attempts == 5:
                    conn.execute(
                        "INSERT INTO notificacoes (usuario_id, tipo, mensagem) VALUES (?, 'conta_bloqueada', ?)",
                        (usuario[0], "Sua conta foi bloqueada por 15 minutos após cinco tentativas de login inválidas."),
                    )
                    account_notice_email = usuario[2]
            conn.execute(
                "INSERT INTO auditoria (ator_id, acao, detalhes, ip, risco) VALUES (?, 'login.falha', ?, ?, 'alto')",
                (usuario[0] if usuario else None, f'{{"tentativas": {tentativas}}}', request.remote_addr),
            )
            conn.commit()
            conn.close()
            if account_notice_email and (app.config.get("EMAIL_SENDER") or app.config.get("EMAIL_HOST")):
                try:
                    _send_email(
                        app,
                        account_notice_email,
                        "Sua conta CorpusLab foi bloqueada por 15 minutos após cinco tentativas inválidas de login.",
                    )
                except Exception:
                    app.logger.exception("Falha ao notificar bloqueio da conta")
            if bloqueado_ate or account_blocked_until:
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
                "SELECT id, nome, email, totp_secret, tipo_conta, two_factor_method FROM usuarios "
                "WHERE id = ? AND totp_ativo = 1 AND ativo = 1",
                (usuario_id,),
            ).fetchone()
            valido = bool(usuario and (
                _verify_2fa_code(conn, usuario_id, codigo)
                if usuario[5] in {"email", "sms"}
                else pyotp.TOTP(usuario[3]).verify(codigo, valid_window=1)
            ))
            if valido:
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'login.2fa_aprovado', '{}', ?)",
                    (usuario[0], request.remote_addr),
                )
                conn.commit()
                conn.close()
                session.pop("pending_2fa_user_id", None)
                session.pop("pending_2fa_method", None)
                return concluir_login(usuario[:3] + (usuario[4],))
            if usuario:
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip, risco) VALUES (?, 'login.2fa_falha', '{}', ?, 'alto')",
                    (usuario[0], request.remote_addr),
                )
                conn.commit()
            conn.close()
            flash("Código de autenticação inválido.")
        return render_template("verificar_2fa.html", metodo=session.get("pending_2fa_method", "totp"))

    @app.route("/seguranca/2fa", methods=["GET", "POST"])
    def configurar_2fa():
        usuario_id = session.get("user_id")
        if not usuario_id:
            flash("Faça login para configurar a autenticação em dois fatores.")
            return redirect(url_for("login"))
        conn = get_connection(app)
        usuario = conn.execute(
            "SELECT nome, email, totp_secret, totp_ativo, two_factor_method, telefone "
            "FROM usuarios WHERE id = ?",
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
            method = request.form.get("metodo", "totp")
            action = request.form.get("acao", "verificar")
            if method in {"email", "sms"} and action == "enviar":
                conn.close()
                if _issue_2fa_code(app, usuario_id, method):
                    session["pending_2fa_setup_method"] = method
                    flash("Código enviado. Ele expira em 10 minutos.")
                else:
                    flash("Não foi possível enviar o código. Verifique o e-mail/telefone e o provedor configurado.")
                return redirect(url_for("configurar_2fa"))
            codigo = request.form.get("codigo", "").replace(" ", "")
            if method in {"email", "sms"}:
                valido = session.get("pending_2fa_setup_method") == method and _verify_2fa_code(conn, usuario_id, codigo)
            else:
                valido = pyotp.TOTP(secret).verify(codigo, valid_window=1)
            if valido:
                conn.execute(
                    "UPDATE usuarios SET totp_ativo = 1, two_factor_method = ? WHERE id = ?",
                    (method, usuario_id),
                )
                conn.execute(
                    "INSERT INTO auditoria (ator_id, acao, detalhes, ip) VALUES (?, 'seguranca.2fa_ativada', ?, ?)",
                    (usuario_id, f'{{"metodo": "{method}"}}', request.remote_addr),
                )
                conn.commit()
                conn.close()
                session.pop("pending_2fa_setup_method", None)
                flash("Autenticação em dois fatores ativada.")
                return redirect(url_for("dashboard"))
            flash("Código inválido. Confira o aplicativo autenticador e tente novamente.")
        conn.close()
        uri = pyotp.TOTP(secret).provisioning_uri(name=usuario[1], issuer_name="CorpusLab")
        return render_template(
            "configurar_2fa.html", secret=secret, uri=uri, ativo=bool(usuario[3]),
            metodo_atual=usuario[4], telefone_configurado=bool(usuario[5]),
            metodo_pendente=session.get("pending_2fa_setup_method"),
        )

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
            # A resposta não revela se o identificador corresponde a uma conta.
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
        exames_recentes = []
        if conta and conta[0] == "paciente":
            exames_recentes = conn.execute(
                """SELECT e.id, e.tipo, e.descricao_cifrada, e.data_exame, e.laudo_cifrado
                   FROM exames e JOIN pacientes p ON p.id = e.paciente_id
                   WHERE p.usuario_id = ? ORDER BY e.data_exame DESC, e.id DESC LIMIT 5""",
                (session["user_id"],),
            ).fetchall()
            exames_recentes = [
                {
                    "id": exam[0],
                    "tipo": exam[1],
                    "descricao": _decrypt_clinical_text(exam[2]),
                    "data_exame": exam[3],
                    "laudo": _decrypt_clinical_text(exam[4]),
                }
                for exam in exames_recentes
            ]
        conn.close()
        if not conta:
            session.clear()
            return redirect(url_for("login"))
        if conta[0] == "admin":
            return redirect(url_for("admin"))
        if conta[0] == "responsavel":
            return redirect(url_for("clinical.exam_list"))
        if conta[0] == "profissional":
            return redirect(url_for("clinical.professional_dashboard"))
        if conta[0] == "paciente":
            # O painel descriptografa os textos somente para o próprio paciente.
            return render_template(
                "dashboard_paciente.html",
                nome=session["user_name"],
                totp_ativo=bool(conta[1]),
                exames_recentes=exames_recentes,
            )
        return render_template("dashboard.html", nome=session["user_name"], tipo_conta=conta[0], totp_ativo=bool(conta[1]))

    @app.route("/admin")
    def admin():
        if "user_id" not in session:
            flash("Faça login para acessar a área administrativa.")
            return redirect(url_for("login"))
        conn = get_connection(app)
        usuario = conn.execute(
            "SELECT tipo_conta, email FROM usuarios WHERE id = ?", (session["user_id"],)
        ).fetchone()
        if not usuario or usuario[0] != "admin":
            conn.close()
            flash("Você não tem permissão para acessar esta área.")
            return redirect(url_for("dashboard"))
        principal = conn.execute(
            "SELECT email_principal FROM configuracao_admin WHERE id = 1"
        ).fetchone()
        primary_email = principal[0] if principal else app.config["ADMIN_EMAIL"]
        is_primary_admin = usuario[1].casefold() == primary_email.casefold()
        admin_count = conn.execute(
            "SELECT COUNT(*) FROM usuarios WHERE tipo_conta = 'admin' AND ativo = 1"
        ).fetchone()[0]
        pending_email = None
        if is_primary_admin:
            pending = conn.execute(
                "SELECT email_pendente FROM configuracao_admin WHERE id = 1"
            ).fetchone()
            pending_email = pending[0] if pending else None
        conn.close()
        return render_template(
            "admin.html",
            email_principal=primary_email,
            is_primary_admin=is_primary_admin,
            can_register=True,
            admin_count=admin_count,
            email_pendente=pending_email,
        )

    @app.route("/logout")
    def logout():
        session.clear()
        flash("Você saiu da conta.")
        return redirect(url_for("home"))

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)