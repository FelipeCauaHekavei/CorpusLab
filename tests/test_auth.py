import os
import re
import sqlite3
import tempfile
import unittest
import base64
import hashlib
from datetime import datetime, timedelta, timezone
from io import BytesIO
from unittest.mock import patch

import pyotp
from PIL import Image
from cryptography.fernet import Fernet
from Corpus_lab.app import _send_email, create_app
from Corpus_lab.database.database import get_connection, init_db
from Corpus_lab.database.models import (
    Administrador,
    Autenticacao2FA,
    Exame,
    Laudo,
    LoginAcesso,
    Notificacao,
    Paciente,
    ProfissionalSaude,
    Responsavel,
    SistemaHospitalar,
    TCLE,
    Usuario,
)
from werkzeug.security import generate_password_hash


def cpf_para_teste(valor):
    base = f"{int(hashlib.sha256(valor.encode()).hexdigest()[:9], 16) % 1_000_000_000:09d}"
    for digit_index in (9, 10):
        total = sum(int(base[position]) * weight for position, weight in enumerate(range(digit_index + 1, 1, -1)))
        remainder = (total * 10) % 11
        base += str(0 if remainder == 10 else remainder)
    return base


class AuthFlowTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_database.db")
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "teste",
                "DATABASE": self.db_path,
                "FILE_ENCRYPTION_KEY": Fernet.generate_key().decode(),
                "HOSPITAL_SYNC_TOKEN": "token-hospital-teste",
                "EMAIL_VERIFICATION_REQUIRED": False,
            }
        )
        self.client = self.app.test_client()

    def test_testing_mode_does_not_inherit_smtp_credentials(self):
        self.assertIsNone(self.app.config["EMAIL_HOST"])
        self.assertIsNone(self.app.config["EMAIL_USERNAME"])
        self.assertIsNone(self.app.config["EMAIL_PASSWORD"])
        self.assertIsNone(self.app.config["EMAIL_FROM"])

    def tearDown(self):
        self.temp_dir.cleanup()

    def criar_conta(self, nome, username, email, tipo_conta="paciente", telefone=""):
        if tipo_conta == "responsavel":
            conn = get_connection(self.app)
            cursor = conn.execute(
                "INSERT INTO usuarios (nome, username, email, senha, telefone, tipo_conta) "
                "VALUES (?, ?, ?, ?, ?, 'responsavel')",
                (nome, username, email, generate_password_hash("Senha-teste-123"), telefone or None),
            )
            conn.execute("INSERT INTO responsaveis (usuario_id) VALUES (?)", (cursor.lastrowid,))
            conn.commit()
            conn.close()
            return None

        return self.client.post(
            "/cadastro",
            data={
                "nome": nome,
                "username": username,
                "email": email,
                "cpf": cpf_para_teste(username),
                "senha": "Senha-teste-123",
                "tipo_conta": tipo_conta,
                "telefone": telefone,
            },
        )

    def enviar_exame(self, paciente_usuario_id=None, exam_type="Hemograma", compartilhamento=None):
        data = {
            "tipo": exam_type,
            "data_exame": "2026-10-08",
            "descricao": "Arquivo enviado para teste",
            "arquivo": (BytesIO(b"%PDF-1.4\nconteudo confidencial\n%%EOF"), "exame.pdf"),
        }
        if paciente_usuario_id:
            data["paciente_usuario_id"] = str(paciente_usuario_id)
        if compartilhamento:
            data["compartilhamento"] = compartilhamento
        return self.client.post("/exames", data=data, content_type="multipart/form-data")

    def criar_profissional_atribuido(self, paciente_usuario_id):
        conn = get_connection(self.app)
        cursor = conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) "
            "VALUES (?, ?, ?, ?, 'profissional')",
            ("Dra. Teste", "medica-teste", "medica-teste@email.com", generate_password_hash("Senha-medica-123")),
        )
        profissional_id = cursor.lastrowid
        conn.execute(
            "INSERT INTO profissional_paciente (profissional_usuario_id, paciente_usuario_id) VALUES (?, ?)",
            (profissional_id, paciente_usuario_id),
        )
        conn.commit()
        conn.close()
        return profissional_id

    def login_profissional_teste(self):
        self.client.get("/logout")
        return self.client.post(
            "/login", data={"username": "medica-teste", "senha": "Senha-medica-123"}
        )

    def test_register_and_login_flow(self):
        response = self.client.post(
            "/cadastro",
            data={"nome": "Ana", "email": "ana@email.com", "cpf": cpf_para_teste("ana"), "senha": "123456"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Cadastro realizado", response.data)

        response = self.client.post(
            "/login",
            data={"username": "ana", "senha": "123456"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Login realizado", response.data)
        self.assertIn(b"Painel do paciente", response.data)
        self.assertIn(b"Ol\xc3\xa1, Ana!", response.data)
        self.assertNotIn(b"Jo\xc3\xa3o Silva", response.data)

    def test_session_is_ephemeral_and_invalidated_after_server_restart(self):
        self.assertFalse(self.app.config["SESSION_PERMANENT"])
        self.criar_conta("Ana", "ana", "ana@email.com")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        session_cookie = self.client.get_cookie("session")
        self.assertIsNotNone(session_cookie)
        self.assertIsNone(session_cookie.expires)

        restarted_app = create_app({
            "TESTING": True,
            "SECRET_KEY": "teste",
            "DATABASE": self.db_path,
            "FILE_ENCRYPTION_KEY": Fernet.generate_key().decode(),
            "EMAIL_VERIFICATION_REQUIRED": False,
        })
        restarted_client = restarted_app.test_client()
        restarted_client.set_cookie("session", session_cookie.value)
        response = restarted_client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.location)

    def test_registration_requires_valid_email_and_mailbox_confirmation(self):
        sent_messages = []
        pending_db = os.path.join(self.temp_dir.name, "email-verification.db")
        pending_app = create_app({
            "TESTING": True,
            "SECRET_KEY": "email-verification-test",
            "DATABASE": pending_db,
            "EMAIL_VERIFICATION_REQUIRED": True,
            "EMAIL_SENDER": lambda destination, message: sent_messages.append((destination, message)),
        })
        client = pending_app.test_client()
        invalid = client.post(
            "/cadastro",
            data={"nome": "Ana", "username": "ana", "email": "nao-e-email", "cpf": cpf_para_teste("ana"), "senha": "Senha-teste-123"},
        )
        self.assertEqual(invalid.status_code, 302)
        conn = get_connection(pending_app)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0], 0)
        conn.close()

        response = client.post(
            "/cadastro",
            data={"nome": "Ana", "username": "ana", "email": "Ana@Example.com", "cpf": cpf_para_teste("ana"), "senha": "Senha-teste-123"},
        )
        self.assertIn("/verificar-email", response.location)
        confirmation_page = client.get(response.location)
        self.assertEqual(confirmation_page.status_code, 200)
        self.assertIn(b"ana@example.com", confirmation_page.data)
        self.assertEqual(sent_messages[0][0], "ana@example.com")
        conn = get_connection(pending_app)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0], 0)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM verificacoes_email").fetchone()[0], 1)
        conn.close()

        code = re.search(r"(\d{6})", sent_messages[0][1]).group(1)
        wrong_code = "000000" if code != "000000" else "999999"
        client.post("/verificar-email", data={"email": "ana@example.com", "codigo": wrong_code})
        conn = get_connection(pending_app)
        attempts = conn.execute("SELECT tentativas FROM verificacoes_email").fetchone()[0]
        conn.close()
        self.assertEqual(attempts, 1)

        response = client.post("/verificar-email", data={"email": "ana@example.com", "codigo": code})
        self.assertIn("/login", response.location)
        conn = get_connection(pending_app)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM usuarios WHERE email = 'ana@example.com'").fetchone()[0], 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM verificacoes_email").fetchone()[0], 0)
        conn.close()
        self.assertIn("/dashboard", client.post(
            "/login", data={"username": "ana", "senha": "Senha-teste-123"}
        ).location)

    def test_smtp_email_falls_back_to_username_as_sender(self):
        self.app.config.update(
            EMAIL_HOST="smtp.example.com",
            EMAIL_PORT=587,
            EMAIL_USERNAME="sender@example.com",
            EMAIL_PASSWORD="password",
            EMAIL_FROM=None,
            EMAIL_USE_TLS=True,
        )
        with patch("Corpus_lab.app.smtplib.SMTP") as smtp_factory:
            _send_email(self.app, "recipient@example.com", "Código de teste")

        smtp = smtp_factory.return_value.__enter__.return_value
        email = smtp.send_message.call_args.args[0]
        self.assertEqual(email["From"], "sender@example.com")
        smtp.starttls.assert_called_once_with()

    def test_smtp_email_uses_implicit_tls_on_port_465(self):
        self.app.config.update(
            EMAIL_HOST="smtp.example.com",
            EMAIL_PORT=465,
            EMAIL_USERNAME="sender@example.com",
            EMAIL_PASSWORD="password",
            EMAIL_FROM="sender@example.com",
            EMAIL_USE_TLS=True,
        )
        with patch("Corpus_lab.app.smtplib.SMTP") as smtp_factory, patch(
            "Corpus_lab.app.smtplib.SMTP_SSL"
        ) as smtp_ssl_factory:
            _send_email(self.app, "recipient@example.com", "Código de teste")

        smtp_factory.assert_not_called()
        smtp = smtp_ssl_factory.return_value.__enter__.return_value
        smtp.starttls.assert_not_called()
        smtp.send_message.assert_called_once()

    def test_public_signup_cannot_claim_admin_email(self):
        response = self.client.post(
            "/cadastro",
            data={"nome": "Intruso", "username": "intruso", "email": "admin@exemplo.com", "cpf": cpf_para_teste("intruso"), "senha": "Senha-teste-123"},
            follow_redirects=True,
        )
        self.assertIn(b"reservado para a administra\xc3\xa7\xc3\xa3o", response.data)
        conn = get_connection(self.app)
        count = conn.execute("SELECT COUNT(*) FROM usuarios WHERE email = 'admin@exemplo.com'").fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_bootstrap_configuration_creates_first_admin(self):
        bootstrap_db = os.path.join(self.temp_dir.name, "bootstrap.db")
        bootstrap_app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "teste-bootstrap",
                "DATABASE": bootstrap_db,
                "ADMIN_EMAIL": "root@corpuslab.test",
                "ADMIN_USERNAME": "rootadmin",
                "ADMIN_BOOTSTRAP_PASSWORD": "Senha-root-123",
            }
        )
        conn = get_connection(bootstrap_app)
        admin = conn.execute(
            "SELECT tipo_conta FROM usuarios WHERE email = 'root@corpuslab.test'"
        ).fetchone()
        conn.close()
        self.assertEqual(admin[0], "admin")
        response = bootstrap_app.test_client().post(
            "/login",
            data={"username": "rootadmin", "senha": "Senha-root-123"},
            follow_redirects=True,
        )
        self.assertIn(b"Administra\xc3\xa7\xc3\xa3o e suporte", response.data)

    def test_csrf_token_is_required_outside_testing_mode(self):
        csrf_app = create_app(
            {
                "SECRET_KEY": "csrf-test-secret",
                "DATABASE": os.path.join(self.temp_dir.name, "csrf.db"),
                "EMAIL_VERIFICATION_REQUIRED": False,
            }
        )
        client = csrf_app.test_client()
        response = client.post(
            "/cadastro",
            data={"nome": "Ana", "username": "ana", "email": "ana@email.com", "cpf": cpf_para_teste("ana"), "senha": "Senha-teste-123"},
        )
        self.assertEqual(response.status_code, 400)

        response = client.get("/cadastro")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', response.data).group(1).decode()
        response = client.post(
            "/cadastro",
            data={
                "csrf_token": token,
                "nome": "Ana",
                "username": "ana",
                "email": "ana@email.com",
                "cpf": cpf_para_teste("ana"),
                "senha": "Senha-teste-123",
            },
        )
        self.assertEqual(response.status_code, 302)

    def test_public_signup_only_creates_patient_accounts(self):
        response = self.client.get("/cadastro")
        self.assertNotIn(b'name="tipo_conta"', response.data)

        self.client.post(
            "/cadastro",
            data={
                "nome": "Responsável",
                "email": "responsavel@email.com",
                "cpf": cpf_para_teste("responsavel"),
                "senha": "123456",
                "username": "responsavel",
                "tipo_conta": "responsavel",
            },
        )

        conn = get_connection(self.app)
        tipo_conta = conn.execute(
            "SELECT tipo_conta FROM usuarios WHERE username = 'responsavel'"
        ).fetchone()[0]
        pacientes = conn.execute("SELECT COUNT(*) FROM pacientes").fetchone()[0]
        responsaveis = conn.execute("SELECT COUNT(*) FROM responsaveis").fetchone()[0]
        conn.close()
        self.assertEqual(tipo_conta, "paciente")
        self.assertEqual(pacientes, 1)
        self.assertEqual(responsaveis, 0)

    def test_public_signup_accepts_cpf_without_checksum_validation(self):
        response = self.client.post(
            "/cadastro",
            data={
                "nome": "Paciente CPF Livre",
                "username": "cpf-livre",
                "email": "cpf-livre@email.com",
                "cpf": "111.111.111-11",
                "senha": "Senha-teste-123",
            },
        )
        self.assertEqual(response.status_code, 302)

        conn = get_connection(self.app)
        cpf = conn.execute(
            "SELECT cpf FROM usuarios WHERE username = 'cpf-livre'"
        ).fetchone()[0]
        conn.close()
        self.assertEqual(cpf, "11111111111")

    def test_existing_database_is_migrated(self):
        legacy_path = os.path.join(self.temp_dir.name, "legacy.db")
        conn = sqlite3.connect(legacy_path)
        conn.execute(
            "CREATE TABLE usuarios (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "nome TEXT NOT NULL, email TEXT NOT NULL UNIQUE, senha TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO usuarios (nome, email, senha) VALUES (?, ?, ?)",
            ("Ana", "ana@email.com", "hash-legado"),
        )
        conn.commit()
        conn.close()

        migrated_app = create_app({"TESTING": True, "SECRET_KEY": "teste", "DATABASE": legacy_path})
        conn = get_connection(migrated_app)
        username = conn.execute("SELECT username FROM usuarios WHERE email = ?", ("ana@email.com",)).fetchone()[0]
        patient_count = conn.execute("SELECT COUNT(*) FROM pacientes").fetchone()[0]
        user_columns = {row[1] for row in conn.execute("PRAGMA table_info(usuarios)")}
        patient_columns = {row[1] for row in conn.execute("PRAGMA table_info(pacientes)")}
        exam_columns = {row[1] for row in conn.execute("PRAGMA table_info(exames)")}
        audit_columns = {row[1] for row in conn.execute("PRAGMA table_info(auditoria)")}
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        conn.close()
        self.assertEqual(username, "ana")
        self.assertEqual(patient_count, 1)
        self.assertTrue({"registro_profissional", "especialidade", "two_factor_method"} <= user_columns)
        self.assertTrue({"historico_clinico_cifrado", "prontuario_informacoes_cifradas"} <= patient_columns)
        self.assertIn("status", exam_columns)
        self.assertIn("risco", audit_columns)
        self.assertTrue({"tcles", "laudos", "codigos_2fa"} <= tables)

    def test_totp_is_required_after_password_when_enabled(self):
        self.client.post(
            "/cadastro",
            data={"nome": "Ana", "email": "ana@email.com", "cpf": cpf_para_teste("ana"), "senha": "123456", "username": "ana"},
        )
        self.client.post("/login", data={"username": "ana", "senha": "123456"})
        self.client.get("/seguranca/2fa")
        conn = get_connection(self.app)
        secret = conn.execute("SELECT totp_secret FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.close()

        response = self.client.post("/seguranca/2fa", data={"codigo": pyotp.TOTP(secret).now()})
        self.assertEqual(response.status_code, 302)
        self.client.get("/logout")
        response = self.client.post("/login", data={"username": "ana", "senha": "123456"})
        self.assertIn("/verificar-2fa", response.location)
        response = self.client.post("/verificar-2fa", data={"codigo": pyotp.TOTP(secret).now()})
        self.assertIn("/dashboard", response.location)

    def test_password_recovery_code_can_be_used_once(self):
        sent_messages = []
        self.app.config["EMAIL_SENDER"] = lambda destination, message: sent_messages.append(message)
        self.client.post(
            "/cadastro",
            data={"nome": "Ana", "email": "ana@email.com", "cpf": cpf_para_teste("ana"), "senha": "123456", "username": "ana"},
        )
        response = self.client.post(
            "/recuperar-senha",
            data={"identificador": "ana", "canal": "email"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        code = re.search(r"(\d{6})", sent_messages[0]).group(1)
        response = self.client.post(
            "/redefinir-senha",
            data={"identificador": "ana", "codigo": code, "senha": "nova-senha"},
            follow_redirects=True,
        )
        self.assertIn(b"Senha redefinida", response.data)
        response = self.client.post("/login", data={"username": "ana", "senha": "nova-senha"})
        self.assertIn("/dashboard", response.location)
        response = self.client.post(
            "/redefinir-senha",
            data={"identificador": "ana", "codigo": code, "senha": "outra-senha"},
            follow_redirects=True,
        )
        self.assertIn("Código inválido ou expirado".encode(), response.data)

    def test_password_recovery_can_send_sms(self):
        sent_messages = []
        self.app.config["SMS_SENDER"] = lambda destination, message: sent_messages.append((destination, message))
        self.client.post(
            "/cadastro",
            data={
                "nome": "Ana",
                "email": "ana@email.com",
                "cpf": cpf_para_teste("ana"),
                "telefone": "+5511999999999",
                "senha": "123456",
                "username": "ana",
            },
        )
        self.client.post(
            "/recuperar-senha",
            data={"identificador": "ana", "canal": "sms"},
        )
        self.assertEqual(sent_messages[0][0], "+5511999999999")
        code = re.search(r"(\d{6})", sent_messages[0][1]).group(1)
        response = self.client.post(
            "/redefinir-senha",
            data={"identificador": "ana", "codigo": code, "senha": "nova-senha"},
            follow_redirects=True,
        )
        self.assertIn(b"Senha redefinida", response.data)

    def test_login_is_locked_after_five_invalid_attempts(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        for _ in range(5):
            self.client.post("/login", data={"username": "ana", "senha": "senha-errada"})

        response = self.client.post(
            "/login",
            data={"username": "ana", "senha": "Senha-teste-123"},
            follow_redirects=True,
        )
        self.assertIn(b"Aguarde 15 minutos", response.data)

    def test_login_lock_is_account_wide_and_notifies_user(self):
        sent_messages = []
        self.app.config["EMAIL_SENDER"] = lambda destination, message: sent_messages.append((destination, message))
        self.criar_conta("Ana", "ana", "ana@email.com")
        for attempt in range(5):
            self.client.post(
                "/login",
                data={"username": "ana", "senha": "senha-errada"},
                environ_base={"REMOTE_ADDR": f"192.0.2.{attempt + 1}"},
            )
        response = self.client.post(
            "/login",
            data={"username": "ana", "senha": "Senha-teste-123"},
            environ_base={"REMOTE_ADDR": "198.51.100.20"},
            follow_redirects=True,
        )
        self.assertIn(b"conta est\xc3\xa1 bloqueada", response.data)
        self.assertEqual(sent_messages[0][0], "ana@email.com")
        conn = get_connection(self.app)
        lock_notice = conn.execute(
            "SELECT COUNT(*) FROM notificacoes WHERE usuario_id = "
            "(SELECT id FROM usuarios WHERE username = 'ana') AND tipo = 'conta_bloqueada'"
        ).fetchone()[0]
        locked_until = conn.execute(
            "SELECT bloqueado_ate FROM usuarios WHERE username = 'ana'"
        ).fetchone()[0]
        conn.close()
        self.assertEqual(lock_notice, 1)
        self.assertIsNotNone(locked_until)

    def test_uploaded_exam_is_encrypted_and_patient_can_view_and_download(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.close()
        self.assertNotIn(b"Adicionar exame", self.client.get("/exames").data)
        response = self.enviar_exame()
        self.assertEqual(response.status_code, 403)
        conn = get_connection(self.app)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM exames").fetchone()[0], 0)
        conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) "
            "VALUES (?, ?, ?, ?, 'admin')",
            ("Admin", "admin-teste", "admin-teste@email.com", generate_password_hash("Senha-admin-123")),
        )
        conn.commit()
        conn.close()
        self.client.get("/logout")
        self.client.post("/login", data={"username": "admin-teste", "senha": "Senha-admin-123"})
        self.assertNotIn(b"Adicionar exame", self.client.get("/exames").data)
        self.assertEqual(self.enviar_exame(patient_id).status_code, 403)

        self.client.get("/logout")
        self.criar_profissional_atribuido(patient_id)
        self.login_profissional_teste()
        response = self.enviar_exame(patient_id)
        self.assertEqual(response.status_code, 302)

        conn = get_connection(self.app)
        stored = conn.execute("SELECT id, arquivo_cifrado FROM exames").fetchone()
        self.assertNotIn(b"conteudo confidencial", stored[1])
        exam_id = stored[0]
        conn.close()

        self.client.get("/logout")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        response = self.client.get(f"/exames/{exam_id}/arquivo")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data.startswith(b"%PDF-"))
        self.assertEqual(response.headers["Cache-Control"], "private, no-store")
        response = self.client.get(f"/exames/{exam_id}/download")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"conteudo confidencial", response.data)

        conn = get_connection(self.app)
        event_count = conn.execute(
            "SELECT COUNT(*) FROM auditoria WHERE exame_id = ? AND acao IN ('exame.arquivo_visualizado', 'exame.baixado')",
            (exam_id,),
        ).fetchone()[0]
        conn.close()
        self.assertEqual(event_count, 2)

    def test_image_exam_download_is_converted_to_pdf(self):
        self.criar_conta("Bia", "bia", "bia@email.com", tipo_conta="responsavel")
        self.criar_conta("Ana", "ana", "ana@email.com")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.close()
        self.criar_profissional_atribuido(patient_id)
        self.login_profissional_teste()
        image = BytesIO()
        Image.new("RGB", (24, 16), color="white").save(image, format="PNG")
        image.seek(0)
        response = self.client.post(
            "/exames",
            data={
                "tipo": "Radiografia",
                "data_exame": "2026-10-08",
                "paciente_usuario_id": str(patient_id),
                "arquivo": (image, "radiografia.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        exam_id = conn.execute("SELECT id FROM exames").fetchone()[0]
        conn.close()
        self.client.get("/logout")
        self.client.post("/login", data={"username": "bia", "senha": "Senha-teste-123"})
        self.assertEqual(self.client.get(f"/exames/{exam_id}/download").status_code, 403)
        self.client.get("/logout")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.client.post("/tcle", data={"consentimento": "on", "assinatura_digital": "Ana"})
        self.client.post(
            f"/exames/{exam_id}/compartilhar",
            data={"responsavel": "bia", "pode_visualizar": "on", "pode_baixar": "on"},
        )
        self.client.get("/logout")
        self.client.post("/login", data={"username": "bia", "senha": "Senha-teste-123"})
        downloaded = self.client.get(f"/exames/{exam_id}/download")
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(downloaded.mimetype, "application/pdf")
        self.assertTrue(downloaded.data.startswith(b"%PDF-"))
        self.assertIn("radiografia.pdf", downloaded.headers["Content-Disposition"])

    def test_five_denied_exam_accesses_notify_patient(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.close()
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.criar_profissional_atribuido(patient_id)
        self.login_profissional_teste()
        self.enviar_exame(patient_id)
        conn = get_connection(self.app)
        exam_id = conn.execute("SELECT id FROM exames").fetchone()[0]
        conn.close()
        self.client.get("/logout")
        self.criar_conta("Bia", "bia", "bia@email.com", tipo_conta="responsavel")
        self.client.post("/login", data={"username": "bia", "senha": "Senha-teste-123"})
        for _ in range(5):
            self.assertEqual(self.client.get(f"/exames/{exam_id}").status_code, 403)
        conn = get_connection(self.app)
        alert_count = conn.execute(
            "SELECT COUNT(*) FROM notificacoes WHERE usuario_id = ? AND tipo = 'acesso_suspeito'",
            (patient_id,),
        ).fetchone()[0]
        high_risk_count = conn.execute(
            "SELECT COUNT(*) FROM auditoria WHERE ator_id = ? AND exame_id = ? "
            "AND acao = 'exame.visualizacao.negado' AND risco = 'alto'",
            (conn.execute("SELECT id FROM usuarios WHERE username = 'bia'").fetchone()[0], exam_id),
        ).fetchone()[0]
        conn.close()
        self.assertEqual(alert_count, 1)
        self.assertEqual(high_risk_count, 5)

    def test_family_access_requires_patient_consent_and_download_permission(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.close()
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.criar_profissional_atribuido(patient_id)
        self.login_profissional_teste()
        self.enviar_exame(patient_id)
        conn = get_connection(self.app)
        exam_id = conn.execute("SELECT id FROM exames").fetchone()[0]
        conn.close()
        self.client.get("/logout")
        self.criar_conta("Bia", "bia", "bia@email.com", tipo_conta="responsavel")
        self.client.post("/login", data={"username": "bia", "senha": "Senha-teste-123"})
        self.assertEqual(self.client.get(f"/exames/{exam_id}").status_code, 403)
        self.client.get("/logout")

        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.assertEqual(self.client.get("/perfil").status_code, 200)
        self.assertEqual(self.client.get("/tcle").status_code, 200)
        response = self.client.post(
            f"/exames/{exam_id}/compartilhar",
            data={"responsavel": "bia", "pode_visualizar": "on"},
        )
        self.assertIn("/tcle", response.location)
        self.client.post("/tcle", data={"consentimento": "on", "assinatura_digital": "Ana"})
        response = self.client.post(
            f"/exames/{exam_id}/compartilhar",
            data={"responsavel": "bia", "pode_visualizar": "on"},
        )
        self.assertEqual(response.status_code, 302)
        self.client.get("/logout")
        self.client.post("/login", data={"username": "bia", "senha": "Senha-teste-123"})
        self.assertEqual(self.client.get(f"/exames/{exam_id}").status_code, 200)
        self.assertEqual(self.client.get(f"/exames/{exam_id}/download").status_code, 403)
        self.assertEqual(self.client.get(f"/exames/{exam_id}/arquivo").status_code, 200)

        conn = get_connection(self.app)
        share_id = conn.execute("SELECT id FROM compartilhamentos WHERE exame_id = ?", (exam_id,)).fetchone()[0]
        conn.close()
        self.client.get("/logout")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.client.post(f"/exames/{exam_id}/compartilhamentos/{share_id}/revogar")
        self.client.get("/logout")
        self.client.post("/login", data={"username": "bia", "senha": "Senha-teste-123"})
        self.assertEqual(self.client.get(f"/exames/{exam_id}").status_code, 403)

        conn = get_connection(self.app)
        consent = conn.execute(
            "SELECT paciente_usuario_id, revogado_em FROM compartilhamentos WHERE id = ?", (share_id,)
        ).fetchone()
        conn.close()
        self.assertEqual(consent[0], patient_id)
        self.assertIsNotNone(consent[1])

    def test_hospital_sync_requires_token_and_saves_exam(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        payload = {
            "external_id": "hospital-123",
            "patient_email": "ana@email.com",
            "tipo": "Radiografia",
            "data_exame": "2026-10-08",
            "file_name": "raio-x.pdf",
            "file_base64": base64.b64encode(b"%PDF-1.4\nlaudo\n%%EOF").decode(),
        }
        response = self.client.post("/api/hospital/exames", json=payload)
        self.assertEqual(response.status_code, 401)
        response = self.client.post(
            "/api/hospital/exames",
            json=payload,
            headers={"Authorization": "Bearer token-hospital-teste"},
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json["status"], "sincronizado")
        response = self.client.post(
            "/api/hospital/exames",
            json=payload,
            headers={"Authorization": "Bearer token-hospital-teste"},
        )
        self.assertEqual(response.status_code, 200)
        self.criar_conta("Bia", "bia", "bia@email.com")
        payload["patient_email"] = "bia@email.com"
        response = self.client.post(
            "/api/hospital/exames",
            json=payload,
            headers={"Authorization": "Bearer token-hospital-teste"},
        )
        self.assertEqual(response.status_code, 409)

        conn = get_connection(self.app)
        exam = conn.execute("SELECT origem, arquivo_cifrado FROM exames WHERE external_id = ?", ("hospital-123",)).fetchone()
        notices = conn.execute("SELECT COUNT(*) FROM notificacoes WHERE tipo = 'novo_exame'").fetchone()[0]
        conn.close()
        self.assertEqual(exam[0], "hospital")
        self.assertNotIn(b"laudo", exam[1])
        self.assertEqual(notices, 1)

    def test_primary_admin_can_manage_support_accounts_without_personal_data(self):
        sent_messages = []
        self.app.config["EMAIL_SENDER"] = lambda destination, message: sent_messages.append((destination, message))
        self.assertEqual(self.app.config["ADMIN_EMAIL"], "felipecauahekaveii@gmail.com")
        self.criar_conta("Ana Paciente", "ana", "ana@email.com")
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) VALUES (?, ?, ?, ?, 'admin')",
            ("Admin principal", "admin-principal", self.app.config["ADMIN_EMAIL"],
             generate_password_hash("Senha-admin-123")),
        )
        conn.commit()
        conn.close()
        self.client.post("/login", data={"username": "admin-principal", "senha": "Senha-admin-123"})
        page = self.client.get("/admin")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(b"Ana Paciente", page.data)
        self.assertNotIn(b"ana@email.com", page.data)
        self.assertEqual(self.client.get("/exames").status_code, 403)
        self.assertEqual(self.client.get("/admin/relatorios/acessos?formato=csv").status_code, 403)
        self.assertEqual(self.client.get(f"/profissional/pacientes/{patient_id}").status_code, 403)
        self.assertEqual(self.client.get("/profissional").status_code, 403)
        self.assertEqual(
            self.client.post("/admin/usuarios/1/pacientes", data={"paciente_usuario_id": str(patient_id)}).status_code,
            403,
        )

        response = self.client.post(
            "/admin/usuarios",
            data={
                "nome": "Suporte",
                "username": "suporte",
                "email": "suporte@corpuslab.com",
                "senha": "Senha-suporte-123",
            },
        )
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        role = conn.execute("SELECT tipo_conta FROM usuarios WHERE username = 'suporte'").fetchone()
        conn.close()
        self.assertEqual(role[0], "admin")

        old_email = self.app.config["ADMIN_EMAIL"]
        response = self.client.post(
            "/admin/email-principal/codigo",
            data={"email": "novo-principal@corpuslab.com"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(sent_messages[0][0], old_email)
        conn = get_connection(self.app)
        challenge = conn.execute(
            "SELECT email_principal, codigo_hash FROM configuracao_admin WHERE id = 1"
        ).fetchone()
        conn.close()
        self.assertEqual(challenge[0], old_email)
        code = re.search(r"(\d{6})", sent_messages[0][1]).group(1)
        self.assertNotEqual(challenge[1], code)
        self.client.post("/admin/email-principal/confirmar", data={"codigo": "000000" if code != "000000" else "999999"})
        conn = get_connection(self.app)
        self.assertEqual(
            conn.execute("SELECT email_principal FROM configuracao_admin WHERE id = 1").fetchone()[0],
            old_email,
        )
        conn.close()
        response = self.client.post("/admin/email-principal/confirmar", data={"codigo": code})
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        changed_email = conn.execute(
            "SELECT email_principal FROM configuracao_admin WHERE id = 1"
        ).fetchone()[0]
        account_email = conn.execute(
            "SELECT email FROM usuarios WHERE username = 'admin-principal'"
        ).fetchone()[0]
        conn.close()
        self.assertEqual(changed_email, "novo-principal@corpuslab.com")
        self.assertEqual(account_email, changed_email)

        self.client.get("/logout")
        self.client.post("/login", data={"username": "suporte", "senha": "Senha-suporte-123"})
        self.assertEqual(self.client.get("/admin").status_code, 200)
        self.assertEqual(
            self.client.post(
                "/admin/usuarios",
                data={
                    "nome": "Outro",
                    "username": "outro",
                    "email": "outro@corpuslab.com",
                    "senha": "Senha-outro-123",
                },
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/admin/email-principal/codigo",
                data={"email": "nao-autorizado@corpuslab.com"},
            ).status_code,
            403,
        )

    def test_primary_admin_can_register_patient_and_doctor_from_admin_panel(self):
        conn = get_connection(self.app)
        conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) VALUES (?, ?, ?, ?, 'admin')",
            (
                "Admin principal",
                "admin-principal",
                self.app.config["ADMIN_EMAIL"],
                generate_password_hash("Senha-admin-123"),
            ),
        )
        conn.commit()
        conn.close()

        self.client.post("/login", data={"username": "admin-principal", "senha": "Senha-admin-123"})
        page = self.client.get("/admin")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Cadastrar m\xc3\xa9dico", page.data)
        self.assertIn(b"registro_profissional", page.data)
        self.assertIn(b'href="/admin/usuarios"', page.data)
        self.assertIn(b'href="/admin/dashboard"', page.data)
        self.assertIn(b'href="/admin/cadastro"', page.data)
        self.assertIn(b'href="/admin/acesso-familiar"', page.data)

        self.assertEqual(self.client.get("/admin/dashboard").status_code, 200)
        self.assertEqual(self.client.get("/admin/cadastro").status_code, 200)
        self.assertEqual(self.client.get("/admin/acesso-familiar").status_code, 200)

        patient_response = self.client.post(
            "/admin/usuarios/cadastrar",
            data={
                "tipo_conta": "paciente",
                "nome": "Paciente Administrativo",
                "username": "paciente-admin",
                "email": "paciente.admin@example.com",
                "cpf": "529.982.247-25",
                "telefone": "(11) 98888-8888",
                "data_nascimento": "1990-05-15",
                "senha": "Senha-paciente-123",
            },
        )
        self.assertEqual(patient_response.status_code, 302)

        response = self.client.post(
            "/admin/usuarios/cadastrar",
            data={
                "tipo_conta": "profissional",
                "nome": "Dra. Marina Lima",
                "username": "dra-marina",
                "email": "marina@clinica.example.com",
                "cpf": "111.111.111-11",
                "telefone": "(11) 99999-9999",
                "registro_profissional": "CRM-SP 123456",
                "especialidade": "Cardiologia",
                "senha": "Senha-medica-123",
            },
        )
        self.assertEqual(response.status_code, 302)

        conn = get_connection(self.app)
        patient = conn.execute(
            """SELECT u.nome, u.username, u.email, u.cpf, u.tipo_conta, u.registro_profissional,
                      u.especialidade, p.data_nascimento
               FROM usuarios u JOIN pacientes p ON p.usuario_id = u.id
               WHERE u.username = 'paciente-admin'"""
        ).fetchone()
        doctor = conn.execute(
            """SELECT nome, username, email, cpf, tipo_conta, registro_profissional, especialidade, ativo
               FROM usuarios WHERE username = 'dra-marina'"""
        ).fetchone()
        invalid_doctor = conn.execute(
            "SELECT 1 FROM usuarios WHERE username = 'medico-invalido'"
        ).fetchone()
        conn.close()
        self.assertEqual(
            patient,
            (
                "Paciente Administrativo",
                "paciente-admin",
                "paciente.admin@example.com",
                "52998224725",
                "paciente",
                None,
                None,
                "1990-05-15",
            ),
        )
        self.assertEqual(
            doctor,
            (
                "Dra. Marina Lima",
                "dra-marina",
                "marina@clinica.example.com",
                "11111111111",
                "profissional",
                "CRM-SP 123456",
                "Cardiologia",
                1,
            ),
        )
        self.assertIsNone(invalid_doctor)

        self.client.get("/logout")
        login = self.client.post(
            "/login",
            data={"username": "dra-marina", "senha": "Senha-medica-123"},
            follow_redirects=False,
        )
        self.assertEqual(login.status_code, 302)
        self.assertEqual(login.location, "/profissional")

        link_response = self.client.post(
            "/profissional/pacientes/vincular",
            data={"nome": "Paciente Administrativo", "cpf": "529.982.247-25"},
        )
        self.assertEqual(link_response.status_code, 302)
        conn = get_connection(self.app)
        assignment = conn.execute(
            """SELECT 1 FROM profissional_paciente
               WHERE profissional_usuario_id = (SELECT id FROM usuarios WHERE username = 'dra-marina')
                 AND paciente_usuario_id = (SELECT id FROM usuarios WHERE username = 'paciente-admin')
                 AND ativo = 1"""
        ).fetchone()
        conn.close()
        self.assertTrue(assignment)

    def test_professional_can_upload_exam_and_attach_report(self):
        sent_messages = []
        self.app.config["EMAIL_SENDER"] = lambda destination, message: sent_messages.append((destination, message))
        self.criar_conta("Ana", "ana", "ana@email.com")
        self.criar_conta("Bia", "bia", "bia@email.com", tipo_conta="responsavel")
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) "
            "VALUES (?, ?, ?, ?, 'profissional')",
            ("Dra. Lia", "lia.med", "lia@hospital.test", generate_password_hash("Senha-med-123")),
        )
        professional_id = conn.execute(
            "SELECT id FROM usuarios WHERE username = 'lia.med'"
        ).fetchone()[0]
        conn.commit()
        conn.close()

        self.client.post("/login", data={"username": "lia.med", "senha": "Senha-med-123"})
        response = self.enviar_exame(patient_id, "Radiografia")
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM exames").fetchone()[0], 0)
        conn.close()
        self.client.get("/logout")
        conn = get_connection(self.app)
        conn.execute(
            "INSERT INTO profissional_paciente (profissional_usuario_id, paciente_usuario_id) VALUES (?, ?)",
            (professional_id, patient_id),
        )
        conn.commit()
        conn.close()
        self.client.post("/login", data={"username": "lia.med", "senha": "Senha-med-123"})
        exam_page = self.client.get("/exames")
        self.assertIn(b'name="compartilhamento"', exam_page.data)
        self.assertNotIn(b'name="confidencial"', exam_page.data)
        response = self.enviar_exame(patient_id, "Radiografia", "familia")
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        exam_id = conn.execute("SELECT id FROM exames").fetchone()[0]
        conn.close()

        self.client.get("/logout")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.client.post("/tcle", data={"consentimento": "on", "assinatura_digital": "Ana"})
        self.client.post(
            f"/exames/{exam_id}/compartilhar",
            data={"responsavel": "bia", "pode_visualizar": "on"},
        )
        self.client.get("/logout")
        self.client.post("/login", data={"username": "lia.med", "senha": "Senha-med-123"})
        response = self.client.post(f"/exames/{exam_id}/laudo", data={"laudo": "Laudo técnico de teste."})
        self.assertEqual(response.status_code, 302)
        response = self.client.post(f"/exames/{exam_id}/status", data={"status": "concluido"})
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        exam = conn.execute("SELECT status FROM exames WHERE id = ?", (exam_id,)).fetchone()
        report = conn.execute(
            "SELECT conteudo, conteudo_cifrado, medico_responsavel_id, data_emissao "
            "FROM laudos WHERE exame_id = ?",
            (exam_id,),
        ).fetchone()
        conn.close()
        self.assertEqual(exam[0], "concluido")
        self.assertEqual(report[0], "")
        self.assertNotIn("Laudo técnico de teste.".encode(), report[1])
        self.assertEqual(report[2], professional_id)
        self.assertTrue(report[3])
        conn = get_connection(self.app)
        patient_notice = conn.execute(
            "SELECT COUNT(*) FROM notificacoes WHERE usuario_id = ? AND exame_id = ? AND tipo = 'laudo_disponivel'",
            (patient_id, exam_id),
        ).fetchone()[0]
        family_id = conn.execute("SELECT id FROM usuarios WHERE username = 'bia'").fetchone()[0]
        family_notice = conn.execute(
            "SELECT COUNT(*) FROM notificacoes WHERE usuario_id = ? AND exame_id = ? AND tipo = 'laudo_disponivel'",
            (family_id, exam_id),
        ).fetchone()[0]
        conn.close()
        self.assertEqual(patient_notice, 1)
        self.assertEqual(family_notice, 1)
        self.assertIn("bia@email.com", [destination for destination, _ in sent_messages])
        self.client.get("/logout")
        response = self.client.post(
            "/login",
            data={"username": "ana", "senha": "Senha-teste-123"},
            follow_redirects=True,
        )
        self.assertIn(b"Painel do paciente", response.data)
        response = self.client.get(f"/exames/{exam_id}")
        self.assertIn(b"Laudo t\xc3\xa9cnico de teste", response.data)

    def test_confidential_exam_is_encrypted_and_hidden_from_family_and_admin(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.close()
        professional_id = self.criar_profissional_atribuido(patient_id)
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        exam_page = self.client.get("/exames")
        self.assertNotIn(b"profissional_responsavel_id", exam_page.data)
        self.assertNotIn(b"Profissional respons\xc3\xa1vel autorizado", exam_page.data)
        response = self.client.post(
            "/exames",
            data={
                "tipo": "Laudo sensível",
                "data_exame": "2026-10-08",
                "descricao": "Descrição reservada",
                "laudo": "Informação clínica reservada",
                "compartilhamento": "profissional",
                "arquivo": (BytesIO(b"%PDF-1.4\nconteudo sigiloso\n%%EOF"), "sigiloso.pdf"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        exam = conn.execute(
            "SELECT id, laudo, laudo_cifrado, descricao, descricao_cifrada, confidencial, "
            "arquivo_cifrado FROM exames"
        ).fetchone()
        exam_id = exam[0]
        stored_report = conn.execute(
            "SELECT conteudo, conteudo_cifrado FROM laudos WHERE exame_id = ?",
            (exam_id,),
        ).fetchone()
        conn.close()
        self.assertIsNone(exam[1])
        self.assertIsNone(exam[3])
        self.assertNotIn("Informação clínica reservada".encode(), exam[2])
        self.assertNotIn("Descrição reservada".encode(), exam[4])
        self.assertNotIn(b"conteudo sigiloso", exam[6])
        self.assertEqual(exam[5], 1)
        self.assertEqual(stored_report[0], "")
        self.assertNotIn("Informação clínica reservada".encode(), stored_report[1])
        self.assertIn("Informação clínica reservada".encode(), self.client.get(f"/exames/{exam_id}").data)
        self.assertIn("Descrição reservada".encode(), self.client.get("/dashboard").data)

        self.client.post("/logout")
        self.client.post("/login", data={"username": "medica-teste", "senha": "Senha-medica-123"})
        self.assertEqual(self.client.get(f"/exames/{exam_id}").status_code, 200)
        self.assertEqual(self.client.get(f"/exames/{exam_id}/arquivo").status_code, 200)

        conn = get_connection(self.app)
        conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) "
            "VALUES (?, ?, ?, ?, 'profissional')",
            ("Outro profissional", "outro-medico", "outro@email.com", generate_password_hash("Senha-outro-123")),
        )
        other_id = conn.execute("SELECT id FROM usuarios WHERE username = 'outro-medico'").fetchone()[0]
        conn.execute(
            "INSERT INTO profissional_paciente (profissional_usuario_id, paciente_usuario_id) VALUES (?, ?)",
            (other_id, patient_id),
        )
        conn.commit()
        conn.close()
        self.client.post("/logout")
        self.client.post("/login", data={"username": "outro-medico", "senha": "Senha-outro-123"})
        self.assertEqual(self.client.get(f"/exames/{exam_id}").status_code, 200)
        self.assertEqual(self.client.get(f"/exames/{exam_id}/arquivo").status_code, 200)

        self.client.post("/logout")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        response = self.client.post("/perfil/codigo-familiar", follow_redirects=True)
        code = re.search(rb"CL-[A-F0-9]{32}", response.data).group().decode()
        self.client.get("/logout")
        self.client.post("/familia/acessar", data={"codigo": code})
        self.assertEqual(self.client.get("/familia").status_code, 200)
        self.assertNotIn(b"Laudo sens\xc3\xadvel", self.client.get("/familia").data)
        self.assertEqual(self.client.get(f"/familia/exames/{exam_id}").status_code, 404)
        self.assertEqual(self.client.get(f"/familia/exames/{exam_id}/arquivo").status_code, 404)

        conn = get_connection(self.app)
        conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) "
            "VALUES (?, ?, ?, ?, 'admin')",
            ("Admin de teste", "admin-privacidade", "admin-privacidade@email.test",
             generate_password_hash("Senha-admin-123")),
        )
        conn.commit()
        conn.close()
        self.client.get("/logout")
        self.client.post("/login", data={"username": "admin-privacidade", "senha": "Senha-admin-123"})
        self.assertEqual(self.client.get(f"/exames/{exam_id}").status_code, 403)
        self.assertEqual(self.client.post("/familia/acessar", data={"codigo": code}).status_code, 403)
        self.assertEqual(self.client.get("/admin/codigos-familia").status_code, 403)

    def test_family_code_access_only_sees_exams_shared_with_code_holder(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.close()
        self.criar_profissional_atribuido(patient_id)
        self.client.post("/login", data={"username": "medica-teste", "senha": "Senha-medica-123"})

        self.assertEqual(
            self.enviar_exame(patient_id, "Exame compartilhado", "familia").status_code,
            302,
        )
        self.assertEqual(
            self.enviar_exame(patient_id, "Exame restrito", "profissional").status_code,
            302,
        )
        conn = get_connection(self.app)
        shared_exam_id = conn.execute(
            "SELECT id FROM exames WHERE tipo = 'Exame compartilhado'"
        ).fetchone()[0]
        restricted_exam_id = conn.execute(
            "SELECT id FROM exames WHERE tipo = 'Exame restrito'"
        ).fetchone()[0]
        conn.close()

        self.client.get("/logout")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        response = self.client.post("/perfil/codigo-familiar", follow_redirects=True)
        code = re.search(rb"CL-[A-F0-9]{32}", response.data).group().decode()
        self.client.get("/logout")

        self.client.post("/familia/acessar", data={"codigo": code})
        family_page = self.client.get("/familia")
        self.assertIn(b"Exame compartilhado", family_page.data)
        self.assertNotIn(b"Exame restrito", family_page.data)
        self.assertEqual(self.client.get(f"/familia/exames/{shared_exam_id}").status_code, 200)
        self.assertEqual(self.client.get(f"/familia/exames/{restricted_exam_id}").status_code, 404)

    def test_legacy_plaintext_reports_and_descriptions_are_migrated(self):
        conn = get_connection(self.app)
        cursor = conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) "
            "VALUES (?, ?, ?, ?, 'paciente')",
            ("Paciente legado", "paciente-legado", "legado@email.test", generate_password_hash("Senha-legado-123")),
        )
        patient_user_id = cursor.lastrowid
        cursor = conn.execute("INSERT INTO pacientes (usuario_id) VALUES (?)", (patient_user_id,))
        patient_id = cursor.lastrowid
        cursor = conn.execute(
            "INSERT INTO exames (paciente_id, tipo, data_exame, descricao, laudo) VALUES (?, ?, ?, ?, ?)",
            (patient_id, "Exame legado", "2026-10-08", "Descrição legado", "Laudo legado"),
        )
        exam_id = cursor.lastrowid
        conn.execute(
            "INSERT INTO laudos (exame_id, conteudo) VALUES (?, ?)",
            (exam_id, "Conteúdo legado"),
        )
        conn.commit()
        conn.close()

        init_db(self.app)

        conn = get_connection(self.app)
        exam = conn.execute(
            "SELECT laudo, laudo_cifrado, descricao, descricao_cifrada FROM exames WHERE id = ?",
            (exam_id,),
        ).fetchone()
        report = conn.execute(
            "SELECT conteudo, conteudo_cifrado FROM laudos WHERE exame_id = ?",
            (exam_id,),
        ).fetchone()
        conn.close()
        cipher = Fernet(self.app.config["FILE_ENCRYPTION_KEY"])
        self.assertIsNone(exam[0])
        self.assertIsNone(exam[2])
        self.assertEqual(cipher.decrypt(exam[1]).decode(), "Laudo legado")
        self.assertEqual(cipher.decrypt(exam[3]).decode(), "Descrição legado")
        self.assertEqual(report[0], "")
        self.assertEqual(cipher.decrypt(report[1]).decode(), "Conteúdo legado")

    def test_patient_profile_tcle_and_family_access_require_consent(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        self.criar_conta("Bia", "bia", "bia@email.com", tipo_conta="responsavel")
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.close()
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        response = self.client.post(
            "/perfil",
            data={"data_nascimento": "1990-04-03", "historico_clinico": "Alergia registrada", "prontuario_informacoes": "Prontuário de teste"},
        )
        self.assertEqual(response.status_code, 302)
        response = self.client.get("/perfil")
        self.assertIn("Alergia registrada".encode(), response.data)
        self.assertIn("Prontuário de teste".encode(), response.data)
        response = self.client.post(
            "/tcle", data={"consentimento": "on", "assinatura_digital": "Ana"}
        )
        self.assertEqual(response.status_code, 302)
        response = self.client.post("/perfil/acessos-familiares", data={"responsavel": "bia"})
        self.assertEqual(response.status_code, 302)

        conn = get_connection(self.app)
        profile = conn.execute(
            "SELECT historico_clinico_cifrado, prontuario_informacoes_cifradas FROM pacientes WHERE usuario_id = ?", (patient_id,)
        ).fetchone()
        tcle = conn.execute("SELECT assinatura_digital, status FROM tcles WHERE paciente_usuario_id = ?", (patient_id,)).fetchone()
        link = conn.execute("SELECT responsavel_id, consentido_em FROM paciente_responsavel WHERE paciente_id = (SELECT id FROM pacientes WHERE usuario_id = ?)", (patient_id,)).fetchone()
        conn.close()
        self.assertNotIn(b"Alergia registrada", profile[0])
        self.assertNotIn("Prontuário de teste".encode(), profile[1])
        self.assertEqual(tuple(tcle), ("Ana", "assinado"))
        self.assertTrue(link[1])

        self.client.get("/logout")
        self.client.post("/login", data={"username": "bia", "senha": "Senha-teste-123"})
        response = self.client.get(f"/familia/pacientes/{patient_id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Alergia registrada".encode(), response.data)
        self.client.get("/logout")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.client.post(f"/perfil/acessos-familiares/{link[0]}/revogar")
        self.client.get("/logout")
        self.client.post("/login", data={"username": "bia", "senha": "Senha-teste-123"})
        self.assertEqual(self.client.get(f"/familia/pacientes/{patient_id}").status_code, 403)

    def test_professional_can_create_only_patient_accounts(self):
        conn = get_connection(self.app)
        conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) VALUES (?, ?, ?, ?, 'profissional')",
            ("Profissional", "prof", "prof@email.com", generate_password_hash("Senha-prof-123")),
        )
        conn.commit()
        professional_id = conn.execute("SELECT id FROM usuarios WHERE username = 'prof'").fetchone()[0]
        conn.close()
        self.client.post("/login", data={"username": "prof", "senha": "Senha-prof-123"})

        dashboard = self.client.get("/profissional")
        self.assertNotIn(b'name="tipo_conta"', dashboard.data)
        self.assertIn(b"Cadastrar paciente", dashboard.data)

        response = self.client.post(
            "/profissional/cadastros",
            data={"tipo_conta": "responsavel", "nome": "Paciente", "username": "paciente", "email": "paciente@email.com", "cpf": cpf_para_teste("paciente"), "senha": "Senha-paciente-123"},
        )
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        patient = conn.execute(
            "SELECT id, tipo_conta FROM usuarios WHERE username = 'paciente'"
        ).fetchone()
        assigned = conn.execute(
            "SELECT 1 FROM profissional_paciente WHERE profissional_usuario_id = ? AND paciente_usuario_id = ? AND ativo = 1",
            (professional_id, patient[0]),
        ).fetchone()
        responsible = conn.execute(
            "SELECT 1 FROM responsaveis r JOIN usuarios u ON u.id = r.usuario_id WHERE u.username = 'paciente'"
        ).fetchone()
        conn.close()
        self.assertEqual(patient[1], "paciente")
        self.assertTrue(assigned)
        self.assertIsNone(responsible)
        response = self.client.post(
            f"/profissional/pacientes/{patient[0]}/historico",
            data={"historico_clinico": "Avaliação revisada", "prontuario_informacoes": "Plano atualizado"},
        )
        self.assertEqual(response.status_code, 302)
        response = self.client.get(f"/profissional/pacientes/{patient[0]}")
        self.assertIn("Avaliação revisada".encode(), response.data)
        conn = get_connection(self.app)
        clinical_data = conn.execute(
            "SELECT historico_clinico_cifrado, prontuario_informacoes_cifradas FROM pacientes WHERE usuario_id = ?",
            (patient[0],),
        ).fetchone()
        family_link = conn.execute(
            "SELECT 1 FROM paciente_responsavel WHERE paciente_id = (SELECT id FROM pacientes WHERE usuario_id = ?)",
            (patient[0],),
        ).fetchone()
        conn.close()
        self.assertNotIn("Avaliação revisada".encode(), clinical_data[0])
        self.assertFalse(family_link)

    def test_email_2fa_code_is_required_at_login(self):
        sent_messages = []
        sent_sms = []
        self.app.config["EMAIL_SENDER"] = lambda destination, message: sent_messages.append((destination, message))
        self.app.config["SMS_SENDER"] = lambda destination, message: sent_sms.append((destination, message))
        self.criar_conta("Ana", "ana", "ana@email.com", telefone="+5511999999999")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        response = self.client.post("/seguranca/2fa", data={"metodo": "email", "acao": "enviar"})
        self.assertEqual(response.status_code, 302)
        code = re.search(r"(\d{6})", sent_messages[-1][1]).group(1)
        response = self.client.post(
            "/seguranca/2fa", data={"metodo": "email", "acao": "verificar", "codigo": code}
        )
        self.assertEqual(response.status_code, 302)
        self.client.get("/logout")
        response = self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.assertIn("/verificar-2fa", response.location)
        login_code = re.search(r"(\d{6})", sent_messages[-1][1]).group(1)
        response = self.client.post("/verificar-2fa", data={"codigo": login_code})
        self.assertIn("/dashboard", response.location)
        response = self.client.post("/seguranca/2fa", data={"metodo": "sms", "acao": "enviar"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(sent_sms[-1][0], "+5511999999999")
        sms_setup_code = re.search(r"(\d{6})", sent_sms[-1][1]).group(1)
        response = self.client.post(
            "/seguranca/2fa", data={"metodo": "sms", "acao": "verificar", "codigo": sms_setup_code}
        )
        self.assertEqual(response.status_code, 302)
        self.client.get("/logout")
        response = self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.assertIn("/verificar-2fa", response.location)
        sms_login_code = re.search(r"(\d{6})", sent_sms[-1][1]).group(1)
        response = self.client.post("/verificar-2fa", data={"codigo": sms_login_code})
        self.assertIn("/dashboard", response.location)
        conn = get_connection(self.app)
        method = conn.execute("SELECT two_factor_method FROM usuarios WHERE username = 'ana'").fetchone()[0]
        remaining = conn.execute("SELECT COUNT(*) FROM codigos_2fa").fetchone()[0]
        conn.close()
        self.assertEqual(method, "sms")
        self.assertEqual(remaining, 0)


class DomainModelTestCase(unittest.TestCase):
    def test_classes_and_domain_methods_match_diagram(self):
        user = Usuario(1, "Ana", "ana@example.test", generate_password_hash("senha-inicial"))
        self.assertTrue(user.login("senha-inicial"))
        user.logout()
        self.assertFalse(user.autenticado)
        user.recuperar_senha("senha-nova-123")
        self.assertTrue(user.login("senha-nova-123"))

        access_log = LoginAcesso.registrar(user, "exame.visualizado", "baixo")
        self.assertEqual(access_log.usuario_id, user.id)
        self.assertEqual(access_log.acao, "exame.visualizado")

        delivery = []
        challenge = Autenticacao2FA()
        challenge.enviar_codigo(user, lambda recipient, code: delivery.append((recipient, code)))
        self.assertEqual(delivery[0][0], user)
        self.assertTrue(challenge.validar_codigo(delivery[0][1]))
        self.assertFalse(challenge.validar_codigo(delivery[0][1]))
        expired = Autenticacao2FA(codigo="123456", data_validade=datetime.now(timezone.utc) - timedelta(seconds=1))
        self.assertFalse(expired.validar_codigo("123456"))

        notice = Notificacao(tipo="novo_exame", mensagem="Exame disponível")
        notice.enviar(user)
        self.assertIn(notice, user.notificacoes)
        self.assertEqual(notice.destinatario_id, user.id)

        patient = Paciente(2, "Ana", "ana@example.test", generate_password_hash("senha-paciente"), estado_clinico="Estável")
        family = Responsavel(3, "Bia", "bia@example.test", generate_password_hash("senha-familiar"))
        with self.assertRaises(PermissionError):
            patient.compartilhar_acesso_com_familiar(family, "visualizar")
        patient.assinar_tcle(TCLE(), "Ana")
        profile_share = patient.compartilhar_acesso_com_familiar(family, "visualizar")
        self.assertEqual(family.consultar_historico(patient), "Estável")

        professional = ProfissionalSaude(
            4, "Dra. Lia", "lia@example.test", generate_password_hash("senha-prof"),
            registro_profissional="CRM-123", especialidade="Clínica médica",
        )
        professional.cadastrar_paciente(patient)
        professional.cadastrar_responsavel(family)
        exam = Exame(id=10, tipo="Hemograma")
        professional.registrar_novo_exame(patient, exam)
        professional.fazer_upload_exame(exam, b"arquivo de exame")
        report = Laudo(conteudo="Hemograma sem alterações", medico_responsavel=professional.nome)
        professional.anexar_laudo_exame(exam, report)
        professional.atualizar_estado_clinico(patient, "Em acompanhamento", "Prontuário atualizado")
        exam_share = patient.compartilhar_acesso_com_familiar(family, "visualizar_baixar", exam)
        self.assertEqual(family.visualizar_exames(patient.visualizar_exames()), [exam])
        self.assertEqual(family.baixar_exame(exam), b"arquivo de exame")
        self.assertEqual(exam.laudo, report)
        report.atualizar_conteudo("Laudo atualizado")
        self.assertEqual(exam.laudo.conteudo, "Laudo atualizado")
        self.assertEqual(patient.revogar_acesso_familiar(family, exam), 1)
        self.assertFalse(exam_share.permite("baixar"))
        self.assertTrue(profile_share.permite("visualizar"))

        administrator = Administrador(5, "Admin", "admin@example.test", generate_password_hash("senha-admin"))
        administrator.gerenciar_usuarios_permissoes(user, ativo=False)
        self.assertFalse(user.ativo)
        event_time = datetime.now(timezone.utc)
        report_entry = LoginAcesso(usuario_id=user.id, acao="login", data_hora=event_time)
        access_report = administrator.gerar_relatorio_acessos(
            [report_entry], inicio=event_time - timedelta(seconds=1), fim=event_time + timedelta(seconds=1)
        )
        self.assertEqual(access_report.registros, [report_entry])
        self.assertTrue(administrator.gerar_relatorio_pdf(access_report).startswith(b"%PDF-"))
        self.assertIn(profile_share, administrator.auditar_compartilhamentos([profile_share]))

        hospital = SistemaHospitalar("https://hospital.example.test/api")
        synced = hospital.sincronizar_exames(lambda endpoint, exams: (endpoint, list(exams)), [exam])
        self.assertEqual(synced, (hospital.endpoint, [exam]))
        with self.assertRaises(ValueError):
            SistemaHospitalar("http://inseguro.test").sincronizar_exames(lambda endpoint, exams: None, [])


if __name__ == "__main__":
    unittest.main()
