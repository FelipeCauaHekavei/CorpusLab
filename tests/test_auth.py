import os
import re
import sqlite3
import tempfile
import unittest
import base64
from io import BytesIO

import pyotp
from cryptography.fernet import Fernet
from Corpus_lab.app import create_app
from Corpus_lab.database.database import get_connection
from werkzeug.security import generate_password_hash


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
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def criar_conta(self, nome, username, email, tipo_conta="paciente", telefone=""):
        return self.client.post(
            "/cadastro",
            data={
                "nome": nome,
                "username": username,
                "email": email,
                "senha": "Senha-teste-123",
                "tipo_conta": tipo_conta,
                "telefone": telefone,
            },
        )

    def enviar_exame(self, paciente_usuario_id=None, exam_type="Hemograma"):
        data = {
            "tipo": exam_type,
            "data_exame": "2026-10-08",
            "descricao": "Arquivo enviado para teste",
            "arquivo": (BytesIO(b"%PDF-1.4\nconteudo confidencial\n%%EOF"), "exame.pdf"),
        }
        if paciente_usuario_id:
            data["paciente_usuario_id"] = str(paciente_usuario_id)
        return self.client.post("/exames", data=data, content_type="multipart/form-data")

    def test_register_and_login_flow(self):
        response = self.client.post(
            "/cadastro",
            data={"nome": "Ana", "email": "ana@email.com", "senha": "123456"},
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

    def test_public_signup_cannot_claim_admin_email(self):
        response = self.client.post(
            "/cadastro",
            data={"nome": "Intruso", "username": "intruso", "email": "admin@exemplo.com", "senha": "Senha-teste-123"},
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
        self.assertIn(b"Usu\xc3\xa1rios cadastrados", response.data)

    def test_csrf_token_is_required_outside_testing_mode(self):
        csrf_app = create_app(
            {
                "SECRET_KEY": "csrf-test-secret",
                "DATABASE": os.path.join(self.temp_dir.name, "csrf.db"),
            }
        )
        client = csrf_app.test_client()
        response = client.post(
            "/cadastro",
            data={"nome": "Ana", "username": "ana", "email": "ana@email.com", "senha": "Senha-teste-123"},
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
                "senha": "Senha-teste-123",
            },
        )
        self.assertEqual(response.status_code, 302)

    def test_patient_and_responsible_profiles_are_created(self):
        self.client.post(
            "/cadastro",
            data={"nome": "Paciente", "email": "paciente@email.com", "senha": "123456", "username": "paciente"},
        )
        self.client.post(
            "/cadastro",
            data={"nome": "Responsável", "email": "responsavel@email.com", "senha": "123456", "username": "responsavel", "tipo_conta": "responsavel"},
        )

        conn = get_connection(self.app)
        pacientes = conn.execute("SELECT COUNT(*) FROM pacientes").fetchone()[0]
        responsaveis = conn.execute("SELECT COUNT(*) FROM responsaveis").fetchone()[0]
        conn.close()
        self.assertEqual(pacientes, 1)
        self.assertEqual(responsaveis, 1)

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
        conn.close()
        self.assertEqual(username, "ana")
        self.assertEqual(patient_count, 1)

    def test_totp_is_required_after_password_when_enabled(self):
        self.client.post(
            "/cadastro",
            data={"nome": "Ana", "email": "ana@email.com", "senha": "123456", "username": "ana"},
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
            data={"nome": "Ana", "email": "ana@email.com", "senha": "123456", "username": "ana"},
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

    def test_uploaded_exam_is_encrypted_and_patient_can_view_and_download(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        response = self.enviar_exame()
        self.assertEqual(response.status_code, 302)

        conn = get_connection(self.app)
        stored = conn.execute("SELECT id, arquivo_cifrado FROM exames").fetchone()
        self.assertNotIn(b"conteudo confidencial", stored[1])
        exam_id = stored[0]
        conn.close()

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

    def test_family_access_requires_patient_consent_and_download_permission(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.close()
        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
        self.enviar_exame()
        conn = get_connection(self.app)
        exam_id = conn.execute("SELECT id FROM exames").fetchone()[0]
        conn.close()
        self.client.get("/logout")
        self.criar_conta("Bia", "bia", "bia@email.com", tipo_conta="responsavel")
        self.client.post("/login", data={"username": "bia", "senha": "Senha-teste-123"})
        self.assertEqual(self.client.get(f"/exames/{exam_id}").status_code, 403)
        self.client.get("/logout")

        self.client.post("/login", data={"username": "ana", "senha": "Senha-teste-123"})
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

    def test_admin_can_create_professional_and_export_audit_report(self):
        conn = get_connection(self.app)
        conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) VALUES (?, ?, ?, ?, 'admin')",
            ("Admin", "admin", "admin@exemplo.com", generate_password_hash("Senha-admin-123")),
        )
        conn.commit()
        conn.close()
        self.client.post("/login", data={"username": "admin", "senha": "Senha-admin-123"})
        response = self.client.post(
            "/admin/usuarios",
            data={"nome": "Dra. Lia", "username": "lia.med", "email": "lia@hospital.test", "senha": "Senha-med-123"},
        )
        self.assertEqual(response.status_code, 302)
        response = self.client.get("/admin/relatorios/acessos?formato=csv")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"login.senha_validada", response.data)
        conn = get_connection(self.app)
        role = conn.execute("SELECT tipo_conta FROM usuarios WHERE username = 'lia.med'").fetchone()[0]
        conn.close()
        self.assertEqual(role, "profissional")

    def test_professional_can_upload_exam_and_attach_report(self):
        self.criar_conta("Ana", "ana", "ana@email.com")
        conn = get_connection(self.app)
        patient_id = conn.execute("SELECT id FROM usuarios WHERE username = 'ana'").fetchone()[0]
        conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) VALUES (?, ?, ?, ?, 'admin')",
            ("Admin", "admin", "admin@exemplo.com", generate_password_hash("Senha-admin-123")),
        )
        conn.commit()
        conn.close()

        self.client.post("/login", data={"username": "admin", "senha": "Senha-admin-123"})
        self.client.post(
            "/admin/usuarios",
            data={"nome": "Dra. Lia", "username": "lia.med", "email": "lia@hospital.test", "senha": "Senha-med-123"},
        )
        conn = get_connection(self.app)
        professional_id = conn.execute("SELECT id FROM usuarios WHERE username = 'lia.med'").fetchone()[0]
        conn.close()
        self.client.get("/logout")
        self.client.post("/login", data={"username": "lia.med", "senha": "Senha-med-123"})
        response = self.enviar_exame(patient_id, "Radiografia")
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM exames").fetchone()[0], 0)
        conn.close()
        self.client.get("/logout")
        self.client.post("/login", data={"username": "admin", "senha": "Senha-admin-123"})
        self.client.post(
            f"/admin/usuarios/{professional_id}/pacientes",
            data={"paciente_usuario_id": str(patient_id)},
        )
        self.client.get("/logout")
        self.client.post("/login", data={"username": "lia.med", "senha": "Senha-med-123"})
        response = self.enviar_exame(patient_id, "Radiografia")
        self.assertEqual(response.status_code, 302)
        conn = get_connection(self.app)
        exam_id = conn.execute("SELECT id FROM exames").fetchone()[0]
        conn.close()

        response = self.client.post(f"/exames/{exam_id}/laudo", data={"laudo": "Laudo técnico de teste."})
        self.assertEqual(response.status_code, 302)
        self.client.get("/logout")
        response = self.client.post(
            "/login",
            data={"username": "ana", "senha": "Senha-teste-123"},
            follow_redirects=True,
        )
        self.assertIn(b"Painel do paciente", response.data)
        response = self.client.get(f"/exames/{exam_id}")
        self.assertIn(b"Laudo t\xc3\xa9cnico de teste", response.data)


if __name__ == "__main__":
    unittest.main()
