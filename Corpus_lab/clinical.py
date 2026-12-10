"""Rotas clínicas, regras de acesso e integração hospitalar do CorpusLab."""

import base64
import hashlib
import hmac
import io
import json
import re
import secrets
import smtplib
import sqlite3
import time
from datetime import date, datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from email_validator import EmailNotValidError, validate_email
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

try:
    from .cpf import is_valid_cpf, normalize_cpf
    from .database.database import get_connection
    from .database.models import (
        Compartilhamento, Exame, Laudo, LoginAcesso, Notificacao, Paciente,
        Responsavel, TCLE, Usuario,
    )
except ImportError:
    from cpf import is_valid_cpf, normalize_cpf
    from database.database import get_connection
    from database.models import (
        Compartilhamento, Exame, Laudo, LoginAcesso, Notificacao, Paciente,
        Responsavel, TCLE, Usuario,
    )


clinical = Blueprint("clinical", __name__)
MAX_EXAM_SIZE = 16 * 1024 * 1024
ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}
ADMIN_EMAIL_CODE_TTL = 600
ADMIN_EMAIL_CODE_MAX_ATTEMPTS = 5
ADMIN_EMAIL_CODE_RESEND_DELAY = 60
FAMILY_CODE_PATTERN = re.compile(r"CL-[A-F0-9]{32}\Z")
FAMILY_PUBLIC_ENDPOINTS = {"clinical.family_access"}
FAMILY_SESSION_ENDPOINTS = {
    "clinical.family_dashboard",
    "clinical.family_exam_detail",
    "clinical.family_exam_file",
    "clinical.family_exam_download",
    "clinical.family_logout",
}


def _connect():
    conn = get_connection(current_app)
    conn.row_factory = sqlite3.Row
    return conn


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _identity(conn):
    family_patient_id = session.get("family_patient_user_id")
    if family_patient_id and not session.get("user_id"):
        patient = conn.execute(
            """SELECT c.versao, u.nome, u.ativo, u.tipo_conta
               FROM codigos_acesso_familiar c JOIN usuarios u ON u.id = c.paciente_usuario_id
               WHERE c.paciente_usuario_id = ?""",
            (family_patient_id,),
        ).fetchone()
        if (
            not patient
            or not patient["ativo"]
            or patient["tipo_conta"] != "paciente"
            or not hmac.compare_digest(patient["versao"], session.get("family_access_version", ""))
        ):
            session.pop("family_patient_user_id", None)
            session.pop("family_access_version", None)
            return None
        return {
            "id": None,
            "nome": patient["nome"],
            "email": "",
            "telefone": None,
            "role": "familia_codigo",
            "patient_user_id": family_patient_id,
        }
    user = conn.execute(
        "SELECT id, nome, email, tipo_conta, telefone, ativo FROM usuarios WHERE id = ?",
        (session.get("user_id"),),
    ).fetchone()
    if not user or not user["ativo"]:
        session.clear()
        return None
    role = user["tipo_conta"]
    return {"id": user["id"], "nome": user["nome"], "email": user["email"], "telefone": user["telefone"], "role": role}


def _family_code_digest(code):
    secret = str(current_app.config["SECRET_KEY"]).encode()
    return hmac.new(secret, code.encode(), hashlib.sha256).hexdigest()


def _issue_family_code(conn, patient_user_id):
    code = f"CL-{secrets.token_hex(16).upper()}"
    version = secrets.token_urlsafe(24)
    # O código é mostrado uma vez; só seu HMAC e a versão de revogação ficam no banco.
    conn.execute(
        """INSERT INTO codigos_acesso_familiar
           (paciente_usuario_id, codigo_hash, versao, criado_em)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(paciente_usuario_id) DO UPDATE SET
               codigo_hash = excluded.codigo_hash,
               versao = excluded.versao,
               criado_em = excluded.criado_em""",
        (patient_user_id, _family_code_digest(code), version, _now()),
    )
    return code


def _is_primary_admin(conn, identity):
    if not identity or identity["role"] != "admin":
        return False
    principal = conn.execute(
        "SELECT email_principal FROM configuracao_admin WHERE id = 1"
    ).fetchone()
    return bool(principal and identity["email"].casefold() == principal["email_principal"].casefold())


@clinical.before_request
def require_login():
    if request.endpoint == "clinical.hospital_sync" or request.endpoint in FAMILY_PUBLIC_ENDPOINTS:
        return None
    if session.get("user_id"):
        pass
    elif session.get("family_patient_user_id") and request.endpoint in FAMILY_SESSION_ENDPOINTS:
        conn = _connect()
        identity = _identity(conn)
        conn.close()
        if identity and identity["role"] == "familia_codigo":
            return None
        return redirect(url_for("home"))
    else:
        return redirect(url_for("login"))
    conn = _connect()
    active = conn.execute(
        "SELECT ativo, tipo_conta FROM usuarios WHERE id = ?",
        (session["user_id"],),
    ).fetchone()
    conn.close()
    if not active or not active["ativo"]:
        session.clear()
        flash("Esta conta está suspensa.")
        return redirect(url_for("login"))
    return None


def _audit(conn, action, actor_id=None, patient_user_id=None, exam_id=None, details=None, risk="baixo"):
    actor = actor_id if actor_id is not None else session.get("user_id")
    event = LoginAcesso.registrar(Usuario(actor, "", "", ""), action, risk)
    conn.execute(
        "INSERT INTO auditoria (ator_id, paciente_usuario_id, exame_id, acao, detalhes, ip, risco) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            event.usuario_id,
            patient_user_id,
            exam_id,
            event.acao,
            json.dumps(details or {}, ensure_ascii=True),
            request.remote_addr,
            event.risco,
        ),
    )


def _notify(conn, user_id, kind, message, exam_id=None):
    recipient = Usuario(user_id, "", "", "")
    notice = Notificacao(tipo=kind, mensagem=message, destinatario_id=user_id)
    notice.enviar(recipient)
    conn.execute(
        "INSERT INTO notificacoes (usuario_id, tipo, mensagem, exame_id, criada_em) VALUES (?, ?, ?, ?, ?)",
        (notice.destinatario_id, notice.tipo, notice.mensagem, exam_id,
         notice.data_hora.strftime("%Y-%m-%d %H:%M:%S")),
    )


def _has_current_tcle(conn, patient_user_id):
    return bool(conn.execute(
        "SELECT 1 FROM tcles WHERE paciente_usuario_id = ? AND versao = '1.0' AND status = 'assinado' LIMIT 1",
        (patient_user_id,),
    ).fetchone())


def _deliver_email(address, subject, message):
    sender = current_app.config.get("EMAIL_SENDER")
    if sender:
        sender(address, message)
        return
    host = current_app.config.get("EMAIL_HOST")
    if not host:
        return
    email = EmailMessage()
    email["Subject"] = subject
    email["From"] = current_app.config.get("EMAIL_FROM") or current_app.config.get("EMAIL_USERNAME", "")
    email["To"] = address
    email.set_content(message)
    with smtplib.SMTP(host, current_app.config.get("EMAIL_PORT", 587), timeout=10) as smtp:
        if current_app.config.get("EMAIL_USE_TLS", True):
            smtp.starttls()
        username = current_app.config.get("EMAIL_USERNAME")
        if username:
            smtp.login(username, current_app.config.get("EMAIL_PASSWORD", ""))
        smtp.send_message(email)


def _fernet():
    configured_key = current_app.config.get("FILE_ENCRYPTION_KEY")
    if configured_key:
        key = configured_key.encode() if isinstance(configured_key, str) else configured_key
    else:
        digest = hashlib.sha256(str(current_app.config["SECRET_KEY"]).encode()).digest()
        key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


def _encrypt_clinical_text(value):
    return _fernet().encrypt(value.encode("utf-8")) if value else None


def _decrypt_clinical_text(value):
    return _fernet().decrypt(value).decode("utf-8") if value else ""


def _validate_file(filename, content):
    safe_name = secure_filename(filename or "")
    extension = safe_name.rpartition(".")[2].lower()
    if not safe_name or extension not in ALLOWED_EXTENSIONS:
        raise ValueError("Envie um arquivo PDF, PNG ou JPEG.")
    if not content or len(content) > MAX_EXAM_SIZE:
        raise ValueError("O arquivo deve ter até 16 MB e não pode estar vazio.")
    if extension == "pdf" and content.startswith(b"%PDF-"):
        mime_type = "application/pdf"
    elif extension == "png" and content.startswith(b"\x89PNG\r\n\x1a\n"):
        mime_type = "image/png"
    elif extension in {"jpg", "jpeg"} and content.startswith(b"\xff\xd8\xff"):
        mime_type = "image/jpeg"
    else:
        raise ValueError("O conteúdo não corresponde a um PDF ou imagem válida.")
    return safe_name, mime_type


def _downloadable_pdf(content, mime_type, filename):
    if mime_type == "application/pdf":
        return content, filename
    image = ImageReader(io.BytesIO(content))
    image_width, image_height = image.getSize()
    page_width, page_height = A4
    margin = 15 * mm
    scale = min((page_width - 2 * margin) / image_width, (page_height - 2 * margin) / image_height)
    width, height = image_width * scale, image_height * scale
    output = io.BytesIO()
    document = canvas.Canvas(output, pagesize=A4)
    document.drawImage(
        image,
        (page_width - width) / 2,
        (page_height - height) / 2,
        width=width,
        height=height,
        preserveAspectRatio=True,
        mask="auto",
    )
    document.save()
    stem = filename.rpartition(".")[0] or filename
    return output.getvalue(), f"{stem}.pdf"


def _validate_prontuario_url(value):
    value = (value or "").strip()
    parsed = urlparse(value)
    if value and (parsed.scheme != "https" or not parsed.netloc):
        raise ValueError("O link do prontuário deve usar HTTPS.")
    return value or None


def _exam_query():
    return """
        SELECT e.id, e.tipo, e.descricao, e.descricao_cifrada, e.data_exame, e.nome_arquivo,
               e.mime_type, e.laudo, e.laudo_cifrado, e.confidencial, e.prontuario_url,
               e.origem, e.criado_em, e.status, e.profissional_id, e.laudo_profissional_id,
               p.usuario_id AS paciente_usuario_id, paciente.nome AS paciente_nome,
               profissional.nome AS profissional_nome, laudo.id AS laudo_id,
               laudo.data_emissao AS laudo_data_emissao,
               laudo.medico_responsavel_id AS laudo_medico_responsavel_id,
               autor_laudo.nome AS laudo_medico_nome
        FROM exames e
        JOIN pacientes p ON p.id = e.paciente_id
        JOIN usuarios paciente ON paciente.id = p.usuario_id
        LEFT JOIN usuarios profissional ON profissional.id = e.profissional_id
        LEFT JOIN laudos laudo ON laudo.exame_id = e.id
        LEFT JOIN usuarios autor_laudo ON autor_laudo.id = laudo.medico_responsavel_id
    """


def _get_exam(conn, exam_id):
    exam = conn.execute(_exam_query() + " WHERE e.id = ?", (exam_id,)).fetchone()
    return _hydrate_exam(exam) if exam else None


def _hydrate_exam(row):
    exam = dict(row)
    if exam.get("laudo_cifrado"):
        exam["laudo"] = _decrypt_clinical_text(exam["laudo_cifrado"])
    if exam.get("descricao_cifrada"):
        exam["descricao"] = _decrypt_clinical_text(exam["descricao_cifrada"])
    return exam


def _can_access(conn, exam, identity, permission="visualizar"):
    if identity["role"] == "admin":
        return False
    if exam["confidencial"] and identity["role"] not in {"paciente", "profissional"}:
        return False
    if identity["role"] == "familia_codigo":
        return (
            not exam["confidencial"]
            and exam["paciente_usuario_id"] == identity["patient_user_id"]
        )
    if identity["role"] == "profissional":
        assignment = conn.execute(
            "SELECT 1 FROM profissional_paciente WHERE profissional_usuario_id = ? "
            "AND paciente_usuario_id = ? AND ativo = 1",
            (identity["id"], exam["paciente_usuario_id"]),
        ).fetchone()
        if not assignment:
            return False
        if exam["confidencial"]:
            # Mesmo atribuído ao paciente, outro profissional não pode abrir um exame sigiloso.
            report_author = (
                exam["laudo_medico_responsavel_id"]
                or exam["laudo_profissional_id"]
                or exam["profissional_id"]
            )
            return report_author == identity["id"]
        return True
    if identity["role"] == "paciente":
        return exam["paciente_usuario_id"] == identity["id"]
    share = conn.execute(
        "SELECT pode_visualizar, pode_baixar FROM compartilhamentos "
        "WHERE exame_id = ? AND responsavel_usuario_id = ? AND revogado_em IS NULL",
        (exam["id"], identity["id"]),
    ).fetchone()
    if not share:
        return False
    level = "visualizar_baixar" if share["pode_visualizar"] and share["pode_baixar"] else (
        "baixar" if share["pode_baixar"] else "visualizar"
    )
    return Compartilhamento(
        paciente_id=exam["paciente_usuario_id"],
        responsavel_id=identity["id"],
        nivel_permissao=level,
    ).permite(permission)


def _record_denied(conn, exam, identity, action):
    _audit(
        conn,
        action + ".negado",
        actor_id=identity["id"],
        patient_user_id=exam["paciente_usuario_id"],
        exam_id=exam["id"],
        risk="alto",
    )
    cutoff = datetime.fromtimestamp(datetime.now().timestamp() - 900, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    count = conn.execute(
        "SELECT COUNT(*) FROM auditoria WHERE ator_id = ? AND acao IN (?, ?) AND criado_em >= ?",
        (identity["id"], "exame.visualizacao.negado", "exame.download.negado", cutoff),
    ).fetchone()[0]
    if count == 5:
        _notify(
            conn,
            exam["paciente_usuario_id"],
            "acesso_suspeito",
            "Detectamos várias tentativas de acesso não autorizado a exames. Revise os compartilhamentos da sua conta.",
            exam["id"],
        )


def _save_exam(conn, patient_user_id, professional_id, exam_type, exam_date, description,
               filename, mime_type, content, report=None, record_url=None, external_id=None,
               origin="local", confidential=False):
    patient = conn.execute("SELECT id FROM pacientes WHERE usuario_id = ?", (patient_user_id,)).fetchone()
    if not patient:
        raise ValueError("Paciente não encontrado.")
    try:
        parsed_date = date.fromisoformat(exam_date)
    except (TypeError, ValueError) as error:
        raise ValueError("Informe uma data de exame válida.") from error
    record_url = _validate_prontuario_url(record_url)
    domain_exam = Exame(tipo=exam_type, data_realizacao=parsed_date, paciente_id=patient["id"])
    if content:
        domain_exam.upload(content)
    # Arquivo, descrição e laudo são cifrados antes de qualquer gravação no SQLite.
    encrypted = _fernet().encrypt(domain_exam.arquivo) if domain_exam.arquivo else None
    file_hash = hashlib.sha256(domain_exam.arquivo).hexdigest() if domain_exam.arquivo else None
    encrypted_report = _encrypt_clinical_text(report)
    encrypted_description = _encrypt_clinical_text(description)
    report_author_id = professional_id if origin != "paciente" else None
    if external_id:
        conn.execute(
            """INSERT INTO exames
                (external_id, paciente_id, profissional_id, tipo, descricao, data_exame,
                 nome_arquivo, mime_type, arquivo_cifrado, hash_arquivo, laudo, laudo_cifrado,
                 descricao_cifrada, confidencial, laudo_profissional_id, prontuario_url, origem)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(external_id) DO UPDATE SET
                    paciente_id = excluded.paciente_id,
                    profissional_id = excluded.profissional_id,
                    tipo = excluded.tipo,
                    descricao = NULL,
                    descricao_cifrada = excluded.descricao_cifrada,
                    data_exame = excluded.data_exame,
                    nome_arquivo = excluded.nome_arquivo,
                    mime_type = excluded.mime_type,
                    arquivo_cifrado = excluded.arquivo_cifrado,
                    hash_arquivo = excluded.hash_arquivo,
                    laudo = NULL,
                    laudo_cifrado = COALESCE(excluded.laudo_cifrado, exames.laudo_cifrado),
                    confidencial = CASE WHEN excluded.confidencial = 1 THEN 1 ELSE exames.confidencial END,
                    laudo_profissional_id = COALESCE(excluded.laudo_profissional_id, exames.laudo_profissional_id),
                    prontuario_url = excluded.prontuario_url,
                    origem = excluded.origem""",
            (
                external_id, patient["id"], professional_id, exam_type, None, parsed_date.isoformat(),
                filename, mime_type, encrypted, file_hash, None, encrypted_report, encrypted_description,
                int(confidential), report_author_id if report else None, record_url, origin,
            ),
        )
        exam_id = conn.execute("SELECT id FROM exames WHERE external_id = ?", (external_id,)).fetchone()[0]
    else:
        cursor = conn.execute(
            """INSERT INTO exames
                (paciente_id, profissional_id, tipo, descricao, data_exame, nome_arquivo,
                 mime_type, arquivo_cifrado, hash_arquivo, laudo, laudo_cifrado,
                 descricao_cifrada, confidencial, laudo_profissional_id, prontuario_url, origem)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                patient["id"], professional_id, exam_type, None, parsed_date.isoformat(),
                filename, mime_type, encrypted, file_hash, None, encrypted_report,
                encrypted_description, int(confidential), report_author_id if report else None,
                record_url, origin,
            ),
        )
        exam_id = cursor.lastrowid
    if report:
        domain_report = Laudo(conteudo=report, medico_responsavel=str(professional_id or ""))
        domain_report.anexar_ao_exame(domain_exam)
        conn.execute(
            """INSERT INTO laudos
               (exame_id, conteudo, conteudo_cifrado, data_emissao, medico_responsavel_id)
               VALUES (?, '', ?, ?, ?) ON CONFLICT(exame_id) DO UPDATE SET
               conteudo = '', conteudo_cifrado = excluded.conteudo_cifrado,
               data_emissao = excluded.data_emissao,
               medico_responsavel_id = COALESCE(excluded.medico_responsavel_id, laudos.medico_responsavel_id)""",
            (
                exam_id,
                encrypted_report,
                domain_report.data_emissao.isoformat(timespec="seconds"),
                report_author_id,
            ),
        )
    return exam_id


def _notify_exam_available(conn, exam_id, patient_user_id, exam_type):
    message = f"Um novo exame do tipo {exam_type} está disponível na sua conta."
    _notify(conn, patient_user_id, "novo_exame", message, exam_id)
    patient = conn.execute("SELECT email FROM usuarios WHERE id = ?", (patient_user_id,)).fetchone()
    return patient["email"] if patient else None


def _send_notice_safely(address, subject, message):
    if not address:
        return
    try:
        _deliver_email(address, subject, message)
    except Exception:
        current_app.logger.exception("Falha ao entregar notificação por e-mail")


@clinical.route("/perfil", methods=["GET", "POST"])
def patient_profile():
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "paciente":
        conn.close()
        abort(403)
    patient = conn.execute(
        "SELECT data_nascimento, historico_clinico_cifrado, prontuario_informacoes_cifradas "
        "FROM pacientes WHERE usuario_id = ?",
        (identity["id"],),
    ).fetchone()
    if request.method == "POST":
        birth_date = request.form.get("data_nascimento", "").strip() or None
        history = request.form.get("historico_clinico", "").strip()
        record_info = request.form.get("prontuario_informacoes", "").strip()
        if len(history) > 8000 or len(record_info) > 4000:
            conn.close()
            flash("As informações excedem o limite permitido.")
            return redirect(url_for("clinical.patient_profile"))
        if birth_date:
            try:
                date.fromisoformat(birth_date)
            except ValueError:
                conn.close()
                flash("Informe uma data de nascimento válida.")
                return redirect(url_for("clinical.patient_profile"))
        conn.execute(
            "UPDATE pacientes SET data_nascimento = ?, historico_clinico_cifrado = ?, "
            "prontuario_informacoes_cifradas = ? WHERE usuario_id = ?",
            (birth_date, _encrypt_clinical_text(history), _encrypt_clinical_text(record_info), identity["id"]),
        )
        _audit(conn, "paciente.dados_clinicos_atualizados", patient_user_id=identity["id"])
        conn.commit()
        conn.close()
        flash("Informações clínicas atualizadas.")
        return redirect(url_for("clinical.patient_profile"))
    patient = dict(patient)
    patient["historico_clinico"] = _decrypt_clinical_text(patient.pop("historico_clinico_cifrado"))
    patient["prontuario_informacoes"] = _decrypt_clinical_text(patient.pop("prontuario_informacoes_cifradas"))
    conn.close()
    return render_template("perfil_paciente.html", identidade=identity, paciente=patient)


@clinical.route("/perfil/codigo-familiar", methods=["POST"])
def generate_patient_family_code():
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "paciente":
        conn.close()
        abort(403)
    code = _issue_family_code(conn, identity["id"])
    _audit(
        conn,
        "familia.codigo_gerado_pelo_paciente",
        patient_user_id=identity["id"],
    )
    conn.commit()
    conn.close()
    flash(f"Novo código familiar (copie agora; ele não será exibido novamente): {code}")
    return redirect(url_for("dashboard"))


@clinical.route("/perfil/acessos-familiares", methods=["POST"])
def authorize_family_access():
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "paciente":
        conn.close()
        abort(403)
    if not _has_current_tcle(conn, identity["id"]):
        conn.close()
        flash("Assine o TCLE vigente antes de autorizar acesso familiar.")
        return redirect(url_for("clinical.sign_tcle"))
    target_name = request.form.get("responsavel", "").strip().lower()
    target = conn.execute(
        "SELECT r.id, u.id AS usuario_id FROM responsaveis r JOIN usuarios u ON u.id = r.usuario_id "
        "WHERE (u.username = ? OR u.email = ?) AND u.ativo = 1",
        (target_name, target_name),
    ).fetchone()
    patient = conn.execute("SELECT id FROM pacientes WHERE usuario_id = ?", (identity["id"],)).fetchone()
    if not target or not patient:
        conn.close()
        flash("Não encontramos uma conta ativa de familiar/responsável.")
        return redirect(url_for("clinical.patient_profile"))
    now = _now()
    conn.execute(
        """INSERT INTO paciente_responsavel
           (paciente_id, responsavel_id, consentido_em, revogado_em) VALUES (?, ?, ?, NULL)
           ON CONFLICT(paciente_id, responsavel_id) DO UPDATE SET
           consentido_em = excluded.consentido_em, revogado_em = NULL""",
        (patient["id"], target["id"], now),
    )
    _audit(conn, "acesso_familiar.autorizado", patient_user_id=identity["id"],
           details={"responsavel_id": target["usuario_id"]})
    _notify(conn, target["usuario_id"], "acesso_paciente_autorizado",
            f"{identity['nome']} autorizou o acesso às informações clínicas compartilhadas.")
    conn.commit()
    conn.close()
    flash("Acesso familiar autorizado. Exames continuam dependendo de compartilhamento individual.")
    return redirect(url_for("clinical.patient_profile"))


@clinical.route("/perfil/acessos-familiares/<int:responsible_id>/revogar", methods=["POST"])
def revoke_family_access(responsible_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "paciente":
        conn.close()
        abort(403)
    cursor = conn.execute(
          """UPDATE paciente_responsavel SET revogado_em = ? WHERE responsavel_id = ? AND revogado_em IS NULL
           AND paciente_id = (SELECT id FROM pacientes WHERE usuario_id = ?)""",
          (_now(), responsible_id, identity["id"]),
    )
    if cursor.rowcount:
        _audit(conn, "acesso_familiar.revogado", patient_user_id=identity["id"],
               details={"responsavel_id": responsible_id})
    conn.commit()
    conn.close()
    return redirect(url_for("clinical.patient_profile"))


@clinical.route("/tcle", methods=["GET", "POST"])
def sign_tcle():
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "paciente":
        conn.close()
        abort(403)
    current = conn.execute(
        "SELECT id, assinatura_digital, data_assinatura FROM tcles "
        "WHERE paciente_usuario_id = ? AND versao = '1.0' AND status = 'assinado' ORDER BY id DESC LIMIT 1",
        (identity["id"],),
    ).fetchone()
    if request.method == "POST":
        signature = request.form.get("assinatura_digital", "").strip()
        if request.form.get("consentimento") != "on" or signature.casefold() != identity["nome"].strip().casefold():
            conn.close()
            flash("Marque o consentimento e digite seu nome completo para assinar.")
            return redirect(url_for("clinical.sign_tcle"))
        term = (
            "Autorizo o tratamento e o compartilhamento dos meus dados clínicos somente com "
            "pessoas e profissionais que eu autorizar no CorpusLab. Posso revogar acessos a qualquer momento."
        )
        patient = Paciente(identity["id"], identity["nome"], identity["email"], "")
        consent = TCLE(versao="1.0")
        try:
            consent.assinar(patient, signature)
        except ValueError:
            conn.close()
            flash("Marque o consentimento e digite seu nome completo para assinar.")
            return redirect(url_for("clinical.sign_tcle"))
        cursor = conn.execute(
            "INSERT INTO tcles (paciente_usuario_id, versao, termo, assinatura_digital, status, data_assinatura) "
            "VALUES (?, '1.0', ?, ?, 'assinado', ?)",
            (identity["id"], term, consent.assinatura_digital,
             consent.data_assinatura.strftime("%Y-%m-%d %H:%M:%S")),
        )
        _audit(conn, "tcle.assinado", patient_user_id=identity["id"], details={"tcle_id": cursor.lastrowid})
        conn.commit()
        conn.close()
        flash("Consentimento registrado.")
        return redirect(url_for("clinical.sign_tcle"))
    conn.close()
    return render_template("tcle.html", identidade=identity, tcle=current)


@clinical.route("/familia")
def family_dashboard():
    conn = _connect()
    identity = _identity(conn)
    if not identity:
        conn.close()
        return redirect(url_for("home"))
    if identity["role"] == "responsavel":
        patients = conn.execute(
            """SELECT u.id, u.nome, pr.parentesco
               FROM paciente_responsavel pr
               JOIN responsaveis r ON r.id = pr.responsavel_id
               JOIN pacientes p ON p.id = pr.paciente_id
               JOIN usuarios u ON u.id = p.usuario_id
               WHERE r.usuario_id = ? AND pr.consentido_em IS NOT NULL
                 AND pr.revogado_em IS NULL
               ORDER BY u.nome""",
            (identity["id"],),
        ).fetchall()
        shared_exams = conn.execute(
            "SELECT COUNT(*) FROM compartilhamentos "
            "WHERE responsavel_usuario_id = ? AND revogado_em IS NULL",
            (identity["id"],),
        ).fetchone()[0]
        unread_notices = conn.execute(
            "SELECT COUNT(*) FROM notificacoes WHERE usuario_id = ? AND lida_em IS NULL",
            (identity["id"],),
        ).fetchone()[0]
        conn.close()
        return render_template(
            "familia_dashboard_dinamico.html",
            identidade=identity,
            pacientes=patients,
            exames_compartilhados=shared_exams,
            notificacoes_nao_lidas=unread_notices,
        )
    if identity["role"] != "familia_codigo":
        conn.close()
        return redirect(url_for("home"))
    exams = conn.execute(
        _exam_query()
        + " WHERE p.usuario_id = ? AND e.confidencial = 0 ORDER BY e.data_exame DESC, e.id DESC",
        (identity["patient_user_id"],),
    ).fetchall()
    exams = [_hydrate_exam(exam) for exam in exams]
    _audit(
        conn,
        "familia.codigo_acesso",
        patient_user_id=identity["patient_user_id"],
        details={"exames_exibidos": len(exams)},
    )
    conn.commit()
    conn.close()
    return render_template("familia_codigo_dashboard.html", identidade=identity, exames=exams)


@clinical.route("/familia/acessar", methods=["POST"])
def family_access():
    code = request.form.get("codigo", "").strip().upper()
    normalized_code = code.replace(" ", "")
    remote_address = request.remote_addr or "unknown"
    rate_key = hashlib.sha256(f"family-code:{remote_address}".encode()).hexdigest()
    now = int(time.time())
    conn = _connect()
    if session.get("user_id"):
        user = conn.execute(
            "SELECT tipo_conta FROM usuarios WHERE id = ?",
            (session["user_id"],),
        ).fetchone()
        conn.close()
        if user and user["tipo_conta"] == "admin":
            abort(403)
        flash("Encerre sua sessão autenticada antes de iniciar um acesso familiar.")
        return redirect(url_for("home"))
    blocked = conn.execute(
        "SELECT tentativas, bloqueado_ate FROM bloqueios_login WHERE chave = ?",
        (rate_key,),
    ).fetchone()
    if blocked and blocked["bloqueado_ate"] and blocked["bloqueado_ate"] > now:
        conn.close()
        flash("Muitas tentativas de acesso. Aguarde 15 minutos e tente novamente.")
        return redirect(url_for("home"))
    # O código é uma credencial bearer; limitar tentativas reduz enumeração por força bruta.
    patient = None
    if FAMILY_CODE_PATTERN.fullmatch(normalized_code):
        patient = conn.execute(
            """SELECT c.paciente_usuario_id, c.versao, u.ativo
               FROM codigos_acesso_familiar c JOIN usuarios u ON u.id = c.paciente_usuario_id
               WHERE c.codigo_hash = ? AND u.tipo_conta = 'paciente'""",
            (_family_code_digest(normalized_code),),
        ).fetchone()
    if not patient or not patient["ativo"]:
        attempts = 0 if blocked and blocked["bloqueado_ate"] and blocked["bloqueado_ate"] <= now else (
            blocked["tentativas"] if blocked else 0
        )
        attempts += 1
        blocked_until = now + 900 if attempts >= 5 else None
        conn.execute(
            """INSERT INTO bloqueios_login (chave, tentativas, bloqueado_ate) VALUES (?, ?, ?)
               ON CONFLICT(chave) DO UPDATE SET
                   tentativas = excluded.tentativas,
                   bloqueado_ate = excluded.bloqueado_ate""",
            (rate_key, attempts, blocked_until),
        )
        conn.execute(
            "INSERT INTO auditoria (acao, detalhes, ip, risco) VALUES "
            "('familia.codigo_invalido', '{}', ?, 'alto')",
            (remote_address,),
        )
        conn.commit()
        conn.close()
        flash("Código inválido. Confira o código e tente novamente.")
        return redirect(url_for("home"))
    conn.execute("DELETE FROM bloqueios_login WHERE chave = ?", (rate_key,))
    _audit(
        conn,
        "familia.codigo_validado",
        patient_user_id=patient["paciente_usuario_id"],
        details={"metodo": "codigo"},
    )
    conn.commit()
    conn.close()
    session.clear()
    session["family_patient_user_id"] = patient["paciente_usuario_id"]
    session["family_access_version"] = patient["versao"]
    return redirect(url_for("clinical.family_dashboard"))


@clinical.route("/familia/pacientes/<int:patient_user_id>")
def family_patient_record(patient_user_id):
    conn = _connect()
    identity = _identity(conn)
    if not identity:
        conn.close()
        abort(403)
    if identity["role"] == "familia_codigo":
        if patient_user_id != identity["patient_user_id"]:
            conn.close()
            abort(404)
        conn.close()
        return redirect(url_for("clinical.family_dashboard"))
    if identity["role"] != "responsavel":
        conn.close()
        abort(403)
    patient = conn.execute(
        """SELECT u.nome, p.data_nascimento, p.historico_clinico_cifrado,
                  p.prontuario_informacoes_cifradas, pr.parentesco
           FROM paciente_responsavel pr
           JOIN responsaveis r ON r.id = pr.responsavel_id
           JOIN pacientes p ON p.id = pr.paciente_id
           JOIN usuarios u ON u.id = p.usuario_id
           WHERE r.usuario_id = ? AND p.usuario_id = ?
             AND pr.consentido_em IS NOT NULL AND pr.revogado_em IS NULL""",
        (identity["id"], patient_user_id),
    ).fetchone()
    if not patient:
        conn.close()
        abort(403)
    patient = dict(patient)
    patient["historico_clinico"] = _decrypt_clinical_text(patient.pop("historico_clinico_cifrado"))
    patient["prontuario_informacoes"] = _decrypt_clinical_text(
        patient.pop("prontuario_informacoes_cifradas")
    )
    conn.close()
    return render_template("familia_paciente.html", paciente=patient)


@clinical.route("/familia/exames/<int:exam_id>")
def family_exam_detail(exam_id):
    conn = _connect()
    identity = _identity(conn)
    exam = _get_exam(conn, exam_id)
    if not identity or identity["role"] != "familia_codigo" or not exam or not _can_access(conn, exam, identity):
        conn.close()
        abort(404)
    _audit(
        conn,
        "exame.visualizado_por_codigo_familiar",
        patient_user_id=identity["patient_user_id"],
        exam_id=exam_id,
    )
    conn.commit()
    conn.close()
    return render_template("familia_codigo_exame.html", exame=exam, identidade=identity)


def _family_exam_file(exam_id, download):
    conn = _connect()
    identity = _identity(conn)
    exam = conn.execute(
        """SELECT e.id, e.arquivo_cifrado, e.nome_arquivo, e.mime_type,
                  e.confidencial, p.usuario_id AS paciente_usuario_id
           FROM exames e JOIN pacientes p ON p.id = e.paciente_id
           WHERE e.id = ?""",
        (exam_id,),
    ).fetchone()
    if (
        not identity
        or identity["role"] != "familia_codigo"
        or not exam
        or exam["confidencial"]
        or exam["paciente_usuario_id"] != identity["patient_user_id"]
    ):
        conn.close()
        abort(404)
    _audit(
        conn,
        "exame.baixado_por_codigo_familiar" if download else "exame.arquivo_visualizado_por_codigo_familiar",
        patient_user_id=identity["patient_user_id"],
        exam_id=exam_id,
    )
    conn.commit()
    conn.close()
    if not exam["arquivo_cifrado"]:
        abort(404)
    try:
        content = _fernet().decrypt(exam["arquivo_cifrado"])
    except InvalidToken:
        current_app.logger.exception("Não foi possível descriptografar exame %s", exam_id)
        abort(500)
    if download:
        content, filename = _downloadable_pdf(content, exam["mime_type"], exam["nome_arquivo"])
        mimetype = "application/pdf"
    else:
        filename = exam["nome_arquivo"]
        mimetype = exam["mime_type"]
    response = send_file(
        io.BytesIO(content),
        mimetype=mimetype,
        as_attachment=download,
        download_name=filename,
        conditional=False,
    )
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@clinical.route("/familia/exames/<int:exam_id>/arquivo")
def family_exam_file(exam_id):
    return _family_exam_file(exam_id, download=False)


@clinical.route("/familia/exames/<int:exam_id>/download")
def family_exam_download(exam_id):
    return _family_exam_file(exam_id, download=True)


@clinical.route("/familia/sair")
def family_logout():
    session.clear()
    flash("Acesso familiar encerrado.")
    return redirect(url_for("home"))


@clinical.route("/profissional")
def professional_dashboard():
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "profissional":
        conn.close()
        abort(403)
    patients_count = conn.execute(
        "SELECT COUNT(*) FROM profissional_paciente WHERE profissional_usuario_id = ? AND ativo = 1",
        (identity["id"],),
    ).fetchone()[0]
    exams_count = conn.execute(
        "SELECT COUNT(*) FROM exames e JOIN pacientes p ON p.id = e.paciente_id "
        "JOIN profissional_paciente pp ON pp.paciente_usuario_id = p.usuario_id "
        "LEFT JOIN laudos l ON l.exame_id = e.id "
        "WHERE pp.profissional_usuario_id = ? AND pp.ativo = 1 "
        "AND (e.confidencial = 0 OR COALESCE(e.laudo_profissional_id, l.medico_responsavel_id, e.profissional_id) = ?)",
        (identity["id"], identity["id"]),
    ).fetchone()[0]
    patients = conn.execute(
        """SELECT u.id, u.nome, u.email, u.cpf, pp.atribuido_em FROM profissional_paciente pp
           JOIN usuarios u ON u.id = pp.paciente_usuario_id
           WHERE pp.profissional_usuario_id = ? AND pp.ativo = 1 ORDER BY u.nome""",
        (identity["id"],),
    ).fetchall()
    conn.close()
    return render_template("profissional_dashboard_dinamico.html", identidade=identity,
                           pacientes_count=patients_count, exames_count=exams_count, pacientes=patients)


@clinical.route("/profissional/cadastros", methods=["POST"])
def professional_create_account():
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "profissional":
        conn.close()
        abort(403)
    account_type = request.form.get("tipo_conta", "")
    name = request.form.get("nome", "").strip()
    username = request.form.get("username", "").strip().lower()
    email = request.form.get("email", "").strip().lower()
    cpf = normalize_cpf(request.form.get("cpf", ""))
    password = request.form.get("senha", "")
    if account_type not in {"paciente", "responsavel"} or not all((name, username, email, password)):
        conn.close()
        flash("Preencha os campos obrigatórios para cadastrar o usuário.")
        return redirect(url_for("clinical.professional_dashboard"))
    if current_app.config["CPF_VALIDATION_REQUIRED"] and not is_valid_cpf(cpf):
        conn.close()
        flash("Informe um CPF válido.")
        return redirect(url_for("clinical.professional_dashboard"))
    if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username) or len(password) < 8:
        conn.close()
        flash("Confira o nome de usuário e use uma senha inicial com pelo menos 8 caracteres.")
        return redirect(url_for("clinical.professional_dashboard"))
    birth_date = request.form.get("data_nascimento", "").strip() or None
    if account_type == "paciente" and birth_date:
        try:
            date.fromisoformat(birth_date)
        except ValueError:
            conn.close()
            flash("Informe uma data de nascimento válida.")
            return redirect(url_for("clinical.professional_dashboard"))
    try:
        cursor = conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, cpf, tipo_conta, telefone) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (name, username, email, generate_password_hash(password), cpf, account_type,
             request.form.get("telefone", "").strip() or None),
        )
        user_id = cursor.lastrowid
        if account_type == "paciente":
            conn.execute(
                "INSERT INTO pacientes (usuario_id, data_nascimento) VALUES (?, ?)",
                (user_id, birth_date),
            )
            conn.execute(
                "INSERT INTO profissional_paciente (profissional_usuario_id, paciente_usuario_id) VALUES (?, ?)",
                (identity["id"], user_id),
            )
        else:
            conn.execute(
                "INSERT INTO responsaveis (usuario_id) VALUES (?)",
                (user_id,),
            )
        _audit(conn, "usuario.criado_por_profissional", patient_user_id=user_id if account_type == "paciente" else None,
               details={"usuario_id": user_id, "tipo_conta": account_type})
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        flash("E-mail, nome de usuário ou CPF já cadastrado.")
        return redirect(url_for("clinical.professional_dashboard"))
    conn.close()
    if account_type == "paciente":
        flash("Paciente cadastrado. O paciente poderá gerar o código familiar em seu próprio perfil.")
    else:
        flash("Responsável cadastrado.")
    return redirect(url_for("clinical.professional_dashboard"))


@clinical.route("/profissional/pacientes/vincular", methods=["POST"])
def professional_link_patient():
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "profissional":
        conn.close()
        abort(403)
    name = request.form.get("nome", "").strip()
    cpf = normalize_cpf(request.form.get("cpf", ""))
    if not name or (
        current_app.config["CPF_VALIDATION_REQUIRED"] and not is_valid_cpf(cpf)
    ):
        conn.close()
        flash("Informe o nome e um CPF válido do paciente.")
        return redirect(url_for("clinical.professional_dashboard"))
    patient = conn.execute(
        """SELECT u.id FROM usuarios u
           WHERE u.tipo_conta = 'paciente' AND u.ativo = 1 AND u.cpf = ?
             AND lower(trim(u.nome)) = lower(trim(?))""",
        (cpf, name),
    ).fetchone()
    if not patient:
        conn.close()
        flash("Paciente não encontrado com esse nome e CPF.")
        return redirect(url_for("clinical.professional_dashboard"))
    conn.execute(
        """INSERT INTO profissional_paciente
           (profissional_usuario_id, paciente_usuario_id, ativo, atribuido_em)
           VALUES (?, ?, 1, ?)
           ON CONFLICT(profissional_usuario_id, paciente_usuario_id) DO UPDATE SET
               ativo = 1, atribuido_em = excluded.atribuido_em""",
        (identity["id"], patient["id"], _now()),
    )
    _audit(
        conn,
        "profissional.paciente_vinculado",
        patient_user_id=patient["id"],
        details={"profissional_usuario_id": identity["id"]},
    )
    conn.commit()
    conn.close()
    flash("Paciente vinculado ao seu atendimento.")
    return redirect(url_for("clinical.professional_dashboard"))


@clinical.route("/profissional/pacientes/<int:patient_user_id>")
def professional_patient_record(patient_user_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "profissional":
        conn.close()
        abort(403)
    patient = conn.execute(
        """SELECT u.id, u.nome, p.data_nascimento, p.historico_clinico_cifrado,
                  p.prontuario_informacoes_cifradas
           FROM usuarios u JOIN pacientes p ON p.usuario_id = u.id
           WHERE u.id = ? AND u.ativo = 1""",
        (patient_user_id,),
    ).fetchone()
    if not patient:
        conn.close()
        abort(404)
    patient = dict(patient)
    patient["historico_clinico"] = _decrypt_clinical_text(patient.pop("historico_clinico_cifrado"))
    patient["prontuario_informacoes"] = _decrypt_clinical_text(patient.pop("prontuario_informacoes_cifradas"))
    if identity["role"] == "profissional":
        assigned = conn.execute(
            "SELECT 1 FROM profissional_paciente WHERE profissional_usuario_id = ? "
            "AND paciente_usuario_id = ? AND ativo = 1",
            (identity["id"], patient_user_id),
        ).fetchone()
        if not assigned:
            conn.close()
            abort(403)
    _audit(conn, "paciente.dados_clinicos.visualizados", patient_user_id=patient_user_id)
    conn.commit()
    conn.close()
    return render_template("profissional_paciente_clinico.html", identidade=identity, paciente=patient)


@clinical.route("/profissional/pacientes/<int:patient_user_id>/historico", methods=["POST"])
def professional_update_patient_record(patient_user_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "profissional":
        conn.close()
        abort(403)
    assigned = conn.execute(
        "SELECT 1 FROM profissional_paciente WHERE profissional_usuario_id = ? "
        "AND paciente_usuario_id = ? AND ativo = 1",
        (identity["id"], patient_user_id),
    ).fetchone()
    patient = conn.execute(
        "SELECT id FROM pacientes WHERE usuario_id = ?",
        (patient_user_id,),
    ).fetchone()
    if not assigned or not patient:
        conn.close()
        abort(403)
    history = request.form.get("historico_clinico", "").strip()
    record_info = request.form.get("prontuario_informacoes", "").strip()
    if len(history) > 8000 or len(record_info) > 4000:
        conn.close()
        flash("As informações excedem o limite permitido.")
        return redirect(url_for("clinical.professional_patient_record", patient_user_id=patient_user_id))
    conn.execute(
        "UPDATE pacientes SET historico_clinico_cifrado = ?, prontuario_informacoes_cifradas = ? WHERE id = ?",
        (_encrypt_clinical_text(history), _encrypt_clinical_text(record_info), patient["id"]),
    )
    _audit(conn, "paciente.dados_clinicos_atualizados_por_profissional", patient_user_id=patient_user_id)
    conn.commit()
    conn.close()
    flash("Dados clínicos atualizados.")
    return redirect(url_for("clinical.professional_patient_record", patient_user_id=patient_user_id))


@clinical.route("/exames", methods=["GET", "POST"])
def exam_list():
    conn = _connect()
    identity = _identity(conn)
    if not identity:
        conn.close()
        return redirect(url_for("login"))
    if identity["role"] == "admin":
        conn.close()
        abort(403)

    if request.method == "POST":
        confidential = "1" in request.form.getlist("confidencial")
        if identity["role"] not in {"profissional"} and not (
            identity["role"] == "paciente" and confidential
        ):
            conn.close()
            abort(403)
        patient_user_id = (
            str(identity["id"])
            if identity["role"] == "paciente"
            else request.form.get("paciente_usuario_id", "")
        )
        upload = request.files.get("arquivo")
        if not upload:
            conn.close()
            flash("Selecione um exame para enviar.")
            return redirect(url_for("clinical.exam_list"))
        content = upload.stream.read(MAX_EXAM_SIZE + 1)
        try:
            filename, mime_type = _validate_file(upload.filename, content)
            exam_type = request.form.get("tipo", "").strip()[:100]
            if not exam_type:
                raise ValueError("Informe o tipo do exame.")
            if not patient_user_id.isdigit():
                raise ValueError("Selecione um paciente válido.")
            if identity["role"] == "profissional":
                assigned = conn.execute(
                    "SELECT 1 FROM profissional_paciente WHERE profissional_usuario_id = ? "
                    "AND paciente_usuario_id = ? AND ativo = 1",
                    (identity["id"], int(patient_user_id)),
                ).fetchone()
                if not assigned:
                    raise ValueError("Você não tem atribuição ativa para esse paciente.")
            elif int(patient_user_id) != identity["id"]:
                conn.close()
                abort(403)
            report = request.form.get("laudo", "").strip()[:12000] or None
            responsible_professional_id = identity["id"] if identity["role"] == "profissional" else None
            if identity["role"] == "paciente" and confidential:
                # O paciente só pode indicar um profissional já atribuído à própria conta.
                selected_professional = request.form.get("profissional_responsavel_id", "").strip()
                if selected_professional:
                    if not selected_professional.isdigit():
                        raise ValueError("Selecione um profissional responsável válido.")
                    assigned = conn.execute(
                        "SELECT 1 FROM profissional_paciente WHERE profissional_usuario_id = ? "
                        "AND paciente_usuario_id = ? AND ativo = 1",
                        (int(selected_professional), identity["id"]),
                    ).fetchone()
                    if not assigned:
                        raise ValueError("O profissional selecionado não está atribuído à sua conta.")
                    responsible_professional_id = int(selected_professional)
            exam_id = _save_exam(
                conn,
                int(patient_user_id),
                responsible_professional_id,
                exam_type,
                request.form.get("data_exame", ""),
                request.form.get("descricao", "").strip()[:2000],
                filename,
                mime_type,
                content,
                report=report,
                record_url=request.form.get("prontuario_url"),
                origin="local" if identity["role"] == "profissional" else "paciente",
                confidential=confidential,
            )
            _audit(
                conn,
                "exame.criado" if identity["role"] == "profissional" else "exame.anexado_pelo_paciente",
                patient_user_id=int(patient_user_id),
                exam_id=exam_id,
                details={"origem": "local" if identity["role"] == "profissional" else "paciente", "tipo": exam_type},
            )
            email = (
                _notify_exam_available(conn, exam_id, int(patient_user_id), exam_type)
                if identity["role"] == "profissional"
                else None
            )
            conn.commit()
        except (ValueError, sqlite3.IntegrityError) as error:
            conn.rollback()
            conn.close()
            flash(str(error))
            return redirect(url_for("clinical.exam_list"))
        conn.close()
        _send_notice_safely(email, "Novo exame disponível", "Um novo exame foi adicionado à sua conta CorpusLab.")
        flash("Exame enviado e criptografado com sucesso.")
        return redirect(url_for("clinical.exam_list"))

    conditions = []
    parameters = []
    if identity["role"] == "paciente":
        conditions.append("p.usuario_id = ?")
        parameters.append(identity["id"])
    elif identity["role"] == "responsavel":
        conditions.append("e.id IN (SELECT exame_id FROM compartilhamentos WHERE responsavel_usuario_id = ? AND pode_visualizar = 1 AND revogado_em IS NULL)")
        parameters.append(identity["id"])
    elif identity["role"] == "profissional":
        conditions.append(
            "p.usuario_id IN (SELECT paciente_usuario_id FROM profissional_paciente "
            "WHERE profissional_usuario_id = ? AND ativo = 1)"
        )
        parameters.append(identity["id"])
        conditions.append(
            "(e.confidencial = 0 OR COALESCE(e.laudo_profissional_id, "
            "laudo.medico_responsavel_id, e.profissional_id) = ?)"
        )
        parameters.append(identity["id"])
        requested_patient = request.args.get("paciente_usuario_id", "").strip()
        if requested_patient.isdigit():
            conditions.append("p.usuario_id = ?")
            parameters.append(int(requested_patient))
    for field, expression in (
        ("tipo", "e.tipo = ?"),
        ("data", "e.data_exame = ?"),
        ("profissional", "profissional.nome LIKE ?"),
    ):
        value = request.args.get(field, "").strip()
        if value:
            conditions.append(expression)
            parameters.append(f"%{value}%" if field == "profissional" else value)
    sql = _exam_query()
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY e.data_exame DESC, e.id DESC"
    exams = [_hydrate_exam(exam) for exam in conn.execute(sql, parameters).fetchall()]
    patients = []
    responsible_professionals = []
    if identity["role"] == "profissional":
        patients = conn.execute(
            "SELECT u.id, u.nome FROM usuarios u JOIN profissional_paciente pp "
            "ON pp.paciente_usuario_id = u.id AND pp.profissional_usuario_id = ? AND pp.ativo = 1 "
            "JOIN pacientes p ON p.usuario_id = u.id WHERE u.ativo = 1 ORDER BY u.nome",
            (identity["id"],),
        ).fetchall()
    elif identity["role"] == "paciente":
        responsible_professionals = conn.execute(
            """SELECT u.id, u.nome FROM usuarios u
               JOIN profissional_paciente pp ON pp.profissional_usuario_id = u.id
               WHERE pp.paciente_usuario_id = ? AND pp.ativo = 1 AND u.ativo = 1
               ORDER BY u.nome""",
            (identity["id"],),
        ).fetchall()
    conn.close()
    return render_template(
        "exames_lista.html",
        exames=exams,
        identidade=identity,
        pacientes=patients,
        profissionais_responsaveis=responsible_professionals,
    )


@clinical.route("/exames/<int:exam_id>")
def exam_detail(exam_id):
    conn = _connect()
    identity = _identity(conn)
    exam = _get_exam(conn, exam_id)
    if not exam:
        conn.close()
        abort(404)
    if not _can_access(conn, exam, identity):
        _record_denied(conn, exam, identity, "exame.visualizacao")
        conn.commit()
        conn.close()
        abort(403)
    _audit(conn, "exame.visualizado", patient_user_id=exam["paciente_usuario_id"], exam_id=exam_id)
    shares = []
    is_owner = identity["role"] == "paciente" and exam["paciente_usuario_id"] == identity["id"]
    if is_owner:
        shares = conn.execute(
            "SELECT c.id, u.nome, u.username, c.pode_visualizar, c.pode_baixar, c.consentido_em "
            "FROM compartilhamentos c JOIN usuarios u ON u.id = c.responsavel_usuario_id "
            "WHERE c.exame_id = ? AND c.revogado_em IS NULL ORDER BY u.nome",
            (exam_id,),
        ).fetchall()
    pode_baixar = _can_access(conn, exam, identity, "baixar")
    conn.commit()
    conn.close()
    return render_template(
        "exame_detalhe.html",
        exame=exam,
        identidade=identity,
        compartilhamentos=shares,
        is_owner=is_owner,
        pode_baixar=pode_baixar,
    )


@clinical.route("/exames/<int:exam_id>/arquivo")
def exam_file(exam_id):
    conn = _connect()
    identity = _identity(conn)
    exam = conn.execute(
        "SELECT e.id, e.arquivo_cifrado, e.nome_arquivo, e.mime_type, p.usuario_id AS paciente_usuario_id "
        "FROM exames e JOIN pacientes p ON p.id = e.paciente_id WHERE e.id = ?",
        (exam_id,),
    ).fetchone()
    if not exam:
        conn.close()
        abort(404)
    full_exam = _get_exam(conn, exam_id)
    if not _can_access(conn, full_exam, identity, "visualizar"):
        _record_denied(conn, full_exam, identity, "exame.visualizacao")
        conn.commit()
        conn.close()
        abort(403)
    _audit(conn, "exame.arquivo_visualizado", patient_user_id=exam["paciente_usuario_id"], exam_id=exam_id)
    conn.commit()
    conn.close()
    if not exam["arquivo_cifrado"]:
        abort(404)
    try:
        content = _fernet().decrypt(exam["arquivo_cifrado"])
    except InvalidToken:
        current_app.logger.exception("Não foi possível descriptografar exame %s", exam_id)
        abort(500)
    response = send_file(
        io.BytesIO(content),
        mimetype=exam["mime_type"],
        as_attachment=False,
        download_name=exam["nome_arquivo"],
        conditional=False,
    )
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@clinical.route("/exames/<int:exam_id>/download")
def exam_download(exam_id):
    conn = _connect()
    identity = _identity(conn)
    exam = conn.execute(
        "SELECT e.id, e.arquivo_cifrado, e.nome_arquivo, e.mime_type, p.usuario_id AS paciente_usuario_id "
        "FROM exames e JOIN pacientes p ON p.id = e.paciente_id WHERE e.id = ?",
        (exam_id,),
    ).fetchone()
    if not exam:
        conn.close()
        abort(404)
    full_exam = _get_exam(conn, exam_id)
    if not _can_access(conn, full_exam, identity, "baixar"):
        _record_denied(conn, full_exam, identity, "exame.download")
        conn.commit()
        conn.close()
        abort(403)
    _audit(conn, "exame.baixado", patient_user_id=exam["paciente_usuario_id"], exam_id=exam_id)
    conn.commit()
    conn.close()
    if not exam["arquivo_cifrado"]:
        abort(404)
    try:
        content = _fernet().decrypt(exam["arquivo_cifrado"])
    except InvalidToken:
        current_app.logger.exception("Não foi possível descriptografar exame %s", exam_id)
        abort(500)
    content, download_name = _downloadable_pdf(content, exam["mime_type"], exam["nome_arquivo"])
    response = send_file(
        io.BytesIO(content),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=download_name,
        conditional=False,
    )
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@clinical.route("/exames/<int:exam_id>/compartilhar", methods=["POST"])
def share_exam(exam_id):
    conn = _connect()
    identity = _identity(conn)
    exam = _get_exam(conn, exam_id)
    if not exam:
        conn.close()
        abort(404)
    if (
        identity["role"] != "paciente"
        or exam["paciente_usuario_id"] != identity["id"]
        or exam["confidencial"]
    ):
        conn.close()
        abort(403)
    if not _has_current_tcle(conn, identity["id"]):
        conn.close()
        flash("Assine o TCLE vigente antes de compartilhar exames.")
        return redirect(url_for("clinical.sign_tcle"))
    target_name = request.form.get("responsavel", "").strip().lower()
    target = conn.execute(
        "SELECT id, nome, email FROM usuarios WHERE (username = ? OR email = ?) "
        "AND tipo_conta = 'responsavel' AND ativo = 1",
        (target_name, target_name),
    ).fetchone()
    if not target:
        conn.close()
        flash("Não encontramos uma conta ativa de familiar/responsável com esses dados.")
        return redirect(url_for("clinical.exam_detail", exam_id=exam_id))
    can_view = request.form.get("pode_visualizar") == "on"
    can_download = can_view and request.form.get("pode_baixar") == "on"
    if not can_view:
        conn.close()
        flash("Selecione a permissão de visualização para compartilhar o exame.")
        return redirect(url_for("clinical.exam_detail", exam_id=exam_id))
    patient = Paciente(identity["id"], identity["nome"], identity["email"], "")
    patient.tcle = TCLE(versao="1.0", status="assinado")
    responsible = Responsavel(target["id"], target["nome"], target["email"], "")
    domain_exam = Exame(id=exam_id, tipo=exam["tipo"])
    permission_level = "visualizar_baixar" if can_download else "visualizar"
    permission = patient.compartilhar_acesso_com_familiar(responsible, permission_level, domain_exam)
    can_view = permission.permite("visualizar")
    can_download = permission.permite("baixar")
    conn.execute(
        """INSERT INTO compartilhamentos
            (exame_id, paciente_usuario_id, responsavel_usuario_id, pode_visualizar, pode_baixar, consentido_em, revogado_em)
            VALUES (?, ?, ?, ?, ?, ?, NULL)
            ON CONFLICT(exame_id, responsavel_usuario_id) DO UPDATE SET
                paciente_usuario_id = excluded.paciente_usuario_id,
                pode_visualizar = excluded.pode_visualizar,
                pode_baixar = excluded.pode_baixar,
                consentido_em = excluded.consentido_em,
                revogado_em = NULL""",
        (exam_id, identity["id"], target["id"], int(can_view), int(can_download), _now()),
    )
    _audit(conn, "compartilhamento.criado", patient_user_id=identity["id"], exam_id=exam_id,
           details={"responsavel_id": target["id"], "pode_visualizar": can_view, "pode_baixar": can_download})
    _notify(conn, target["id"], "exame_compartilhado", f"{identity['nome']} compartilhou um exame com você.", exam_id)
    conn.commit()
    conn.close()
    _send_notice_safely(target["email"], "Exame compartilhado", f"{identity['nome']} compartilhou um exame com você no CorpusLab.")
    flash("Compartilhamento registrado com seu consentimento.")
    return redirect(url_for("clinical.exam_detail", exam_id=exam_id))


@clinical.route("/exames/<int:exam_id>/compartilhamentos/<int:share_id>/revogar", methods=["POST"])
def revoke_share(exam_id, share_id):
    conn = _connect()
    identity = _identity(conn)
    exam = _get_exam(conn, exam_id)
    if not exam or identity["role"] != "paciente" or exam["paciente_usuario_id"] != identity["id"]:
        conn.close()
        abort(403)
    share = conn.execute(
        "SELECT responsavel_usuario_id FROM compartilhamentos WHERE id = ? AND exame_id = ? AND revogado_em IS NULL",
        (share_id, exam_id),
    ).fetchone()
    if not share:
        conn.close()
        abort(404)
    conn.execute("UPDATE compartilhamentos SET revogado_em = ? WHERE id = ?", (_now(), share_id))
    _audit(conn, "compartilhamento.revogado", patient_user_id=identity["id"], exam_id=exam_id,
           details={"responsavel_id": share["responsavel_usuario_id"]})
    _notify(conn, share["responsavel_usuario_id"], "acesso_revogado", "O acesso compartilhado a um exame foi revogado.", exam_id)
    conn.commit()
    conn.close()
    flash("Acesso do familiar revogado.")
    return redirect(url_for("clinical.exam_detail", exam_id=exam_id))


@clinical.route("/exames/<int:exam_id>/laudo", methods=["POST"])
def attach_report(exam_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "profissional":
        conn.close()
        abort(403)
    exam = _get_exam(conn, exam_id)
    if not exam:
        conn.close()
        abort(404)
    if not _can_access(conn, exam, identity):
        conn.close()
        abort(403)
    report = request.form.get("laudo", "").strip()
    if not report:
        conn.close()
        flash("O laudo não pode ficar vazio.")
        return redirect(url_for("clinical.exam_detail", exam_id=exam_id))
    report = report[:12000]
    domain_exam = Exame(id=exam_id, tipo=exam["tipo"])
    domain_report = Laudo(conteudo=report, medico_responsavel=identity["nome"])
    try:
        domain_report.anexar_ao_exame(domain_exam)
    except ValueError:
        conn.close()
        flash("O laudo não pode ficar vazio.")
        return redirect(url_for("clinical.exam_detail", exam_id=exam_id))
    submitted_confidentiality = request.form.getlist("confidencial")
    # Formulários antigos sem o campo mantêm o nível de sigilo existente.
    confidential = (
        "1" in submitted_confidentiality
        if submitted_confidentiality
        else bool(exam["confidencial"])
    )
    encrypted_report = _encrypt_clinical_text(report)
    conn.execute(
        """UPDATE exames SET laudo = NULL, laudo_cifrado = ?, laudo_profissional_id = ?,
           confidencial = ? WHERE id = ?""",
        (encrypted_report, identity["id"], int(confidential), exam_id),
    )
    conn.execute(
          """INSERT INTO laudos
              (exame_id, conteudo, conteudo_cifrado, data_emissao, medico_responsavel_id)
              VALUES (?, '', ?, ?, ?) ON CONFLICT(exame_id) DO UPDATE SET
              conteudo = '', conteudo_cifrado = excluded.conteudo_cifrado,
              data_emissao = excluded.data_emissao,
              medico_responsavel_id = excluded.medico_responsavel_id""",
          (
              exam_id,
              encrypted_report,
              domain_report.data_emissao.strftime("%Y-%m-%d %H:%M:%S"),
              identity["id"],
          ),
    )
    _audit(conn, "laudo.anexado", patient_user_id=exam["paciente_usuario_id"], exam_id=exam_id)
    notice_message = "Um profissional adicionou um laudo a um exame compartilhado com você."
    _notify(conn, exam["paciente_usuario_id"], "laudo_disponivel", "Um profissional adicionou um laudo a um exame.", exam_id)
    patient_email = conn.execute("SELECT email FROM usuarios WHERE id = ?", (exam["paciente_usuario_id"],)).fetchone()[0]
    family_recipients = conn.execute(
        """SELECT u.id, u.email FROM compartilhamentos c JOIN usuarios u ON u.id = c.responsavel_usuario_id
           WHERE c.exame_id = ? AND c.pode_visualizar = 1 AND c.revogado_em IS NULL AND u.ativo = 1""",
        (exam_id,),
    ).fetchall() if not confidential else []
    for recipient in family_recipients:
        _notify(conn, recipient["id"], "laudo_disponivel", notice_message, exam_id)
    conn.commit()
    conn.close()
    _send_notice_safely(patient_email, "Laudo disponível", "Um profissional adicionou um laudo a um exame na sua conta CorpusLab.")
    for recipient in family_recipients:
        _send_notice_safely(recipient["email"], "Novo laudo disponível", notice_message)
    flash("Laudo anexado e paciente notificado.")
    return redirect(url_for("clinical.exam_detail", exam_id=exam_id))


@clinical.route("/exames/<int:exam_id>/status", methods=["POST"])
def update_exam_status(exam_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "profissional":
        conn.close()
        abort(403)
    exam = _get_exam(conn, exam_id)
    if not exam:
        conn.close()
        abort(404)
    if not _can_access(conn, exam, identity):
        conn.close()
        abort(403)
    status = request.form.get("status", "")
    if status not in {"disponivel", "em_analise", "concluido"}:
        conn.close()
        abort(400)
    conn.execute("UPDATE exames SET status = ? WHERE id = ?", (status, exam_id))
    _audit(conn, "exame.status_atualizado", patient_user_id=exam["paciente_usuario_id"],
           exam_id=exam_id, details={"status": status})
    conn.commit()
    conn.close()
    flash("Status do exame atualizado.")
    return redirect(url_for("clinical.exam_detail", exam_id=exam_id))


@clinical.route("/exames/<int:exam_id>/prontuario")
def open_record(exam_id):
    conn = _connect()
    identity = _identity(conn)
    exam = _get_exam(conn, exam_id)
    if not exam:
        conn.close()
        abort(404)
    if not _can_access(conn, exam, identity):
        _record_denied(conn, exam, identity, "prontuario.visualizacao")
        conn.commit()
        conn.close()
        abort(403)
    record_url = exam["prontuario_url"]
    _audit(conn, "prontuario.acessado", patient_user_id=exam["paciente_usuario_id"], exam_id=exam_id)
    conn.commit()
    conn.close()
    if not record_url:
        flash("Este exame não possui prontuário eletrônico vinculado.")
        return redirect(url_for("clinical.exam_detail", exam_id=exam_id))
    return redirect(record_url)


@clinical.route("/notificacoes", methods=["GET", "POST"])
def notifications():
    conn = _connect()
    identity = _identity(conn)
    if request.method == "POST":
        notification_id = request.form.get("notificacao_id", "")
        cursor = conn.execute(
            "UPDATE notificacoes SET lida_em = ? WHERE id = ? AND usuario_id = ? AND lida_em IS NULL",
            (_now(), notification_id, identity["id"]),
        )
        if cursor.rowcount:
            _audit(conn, "notificacao.marcada_como_lida", details={"notificacao_id": notification_id})
        conn.commit()
    notices = conn.execute(
        "SELECT id, tipo, mensagem, exame_id, lida_em, criada_em FROM notificacoes "
        "WHERE usuario_id = ? ORDER BY criada_em DESC LIMIT 100",
        (identity["id"],),
    ).fetchall()
    conn.close()
    return render_template("notificacoes.html", notificacoes=notices, identidade=identity)


@clinical.route("/admin/usuarios", methods=["GET", "POST"])
def manage_users():
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "admin":
        conn.close()
        abort(403)
    if request.method == "GET":
        can_manage = _is_primary_admin(conn, identity)
        users = conn.execute(
            """SELECT id, nome, username, email, cpf, tipo_conta, ativo,
                      registro_profissional, especialidade
               FROM usuarios ORDER BY tipo_conta, nome"""
        ).fetchall()
        patients = conn.execute(
            "SELECT u.id, u.nome FROM usuarios u JOIN pacientes p ON p.usuario_id = u.id "
            "WHERE u.ativo = 1 ORDER BY u.nome"
        ).fetchall()
        assignments = conn.execute(
            """SELECT pp.profissional_usuario_id, pp.paciente_usuario_id, paciente.nome AS paciente_nome
               FROM profissional_paciente pp JOIN usuarios paciente
                 ON paciente.id = pp.paciente_usuario_id
               WHERE pp.ativo = 1 ORDER BY paciente.nome"""
        ).fetchall()
        conn.close()
        return render_template(
            "admin_usuarios_dinamico.html",
            usuarios=users,
            pacientes=patients,
            atribuicoes=assignments,
            can_manage=can_manage,
            can_register=True,
        )
    if not _is_primary_admin(conn, identity):
        conn.close()
        abort(403)
    conn.close()

    nome = request.form.get("nome", "").strip()
    username = request.form.get("username", "").strip().lower()
    email = request.form.get("email", "").strip().lower()
    cpf = normalize_cpf(request.form.get("cpf", ""))
    senha = request.form.get("senha", "")
    try:
        email = validate_email(email, check_deliverability=False).normalized.lower()
    except EmailNotValidError:
        flash("Informe um endereço de e-mail válido.")
        return redirect(url_for("admin"))
    if (
        not nome
        or not re.fullmatch(r"[a-z0-9_.-]{3,32}", username)
        or len(senha) < 12
    ):
        flash("Informe nome, usuário válido e uma senha inicial com pelo menos 12 caracteres.")
        return redirect(url_for("admin"))

    conn = _connect()
    identity = _identity(conn)
    if not _is_primary_admin(conn, identity):
        conn.close()
        abort(403)
    principal = conn.execute(
        "SELECT email_principal FROM configuracao_admin WHERE id = 1"
    ).fetchone()
    if email == principal["email_principal"].casefold():
        conn.close()
        flash("O e-mail principal não pode ser usado por outra conta.")
        return redirect(url_for("admin"))
    try:
        cursor = conn.execute(
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta) "
            "VALUES (?, ?, ?, ?, 'admin')",
            (nome[:100], username, email, generate_password_hash(senha)),
        )
        _audit(
            conn,
            "administracao.admin_suporte_criado",
            details={"usuario_id": cursor.lastrowid},
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        flash("E-mail, nome de usuário ou CPF já cadastrado.")
        return redirect(url_for("admin"))
    conn.close()
    flash("Conta de administrador de suporte criada.")
    return redirect(url_for("admin"))


@clinical.route("/admin/dashboard")
def admin_dashboard():
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "admin":
        conn.close()
        abort(403)
    counts = conn.execute(
        """SELECT
               (SELECT COUNT(*) FROM usuarios) AS users,
               (SELECT COUNT(*) FROM usuarios WHERE tipo_conta = 'profissional' AND ativo = 1) AS professionals,
               (SELECT COUNT(*) FROM usuarios WHERE tipo_conta = 'paciente' AND ativo = 1) AS patients,
               (SELECT COUNT(*) FROM usuarios WHERE tipo_conta = 'admin' AND ativo = 1) AS admins"""
    ).fetchone()
    is_primary_admin = _is_primary_admin(conn, identity)
    conn.close()
    return render_template(
        "admin-dashboard.html",
        counts=counts,
        is_primary_admin=is_primary_admin,
        can_register=True,
        admin_name=identity["nome"],
    )


@clinical.route("/admin/cadastro")
def admin_register():
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "admin":
        conn.close()
        abort(403)
    conn.close()
    return render_template("admin-cadastro.html", is_primary_admin=True, can_register=True)


@clinical.route("/admin/acesso-familiar")
def admin_family_access():
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "admin":
        conn.close()
        abort(403)
    is_primary_admin = _is_primary_admin(conn, identity)
    conn.close()
    return render_template(
        "admin-familia.html",
        is_primary_admin=is_primary_admin,
        can_register=True,
    )


@clinical.route("/admin/usuarios/cadastrar", methods=["POST"])
def admin_create_user():
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "admin":
        conn.close()
        return redirect(url_for("dashboard"))
    account_type = request.form.get("tipo_conta", "")
    name = request.form.get("nome", "").strip()
    username = request.form.get("username", "").strip().lower()
    email = request.form.get("email", "").strip().lower()
    cpf = normalize_cpf(request.form.get("cpf", ""))
    password = request.form.get("senha", "")
    try:
        email = validate_email(email, check_deliverability=False).normalized.lower()
    except EmailNotValidError:
        conn.close()
        flash("Informe um endereço de e-mail válido.")
        return redirect(url_for("clinical.manage_users"))
    if (
        account_type not in {"paciente", "profissional"}
        or not name
        or not re.fullmatch(r"[a-z0-9_.-]{3,32}", username)
        or len(password) < 12
    ):
        conn.close()
        flash("Confira os dados, selecione paciente ou profissional e use senha inicial com 12 caracteres.")
        return redirect(url_for("clinical.manage_users"))
    if current_app.config["CPF_VALIDATION_REQUIRED"] and not is_valid_cpf(cpf):
        conn.close()
        flash("Informe um CPF válido.")
        return redirect(url_for("clinical.manage_users"))
    registration = request.form.get("registro_profissional", "").strip()
    specialty = request.form.get("especialidade", "").strip()
    if account_type == "profissional" and not all((registration, specialty)):
        conn.close()
        flash("Informe o registro e a especialidade do profissional.")
        return redirect(url_for("clinical.manage_users"))
    birth_date = request.form.get("data_nascimento", "").strip() or None
    if account_type == "paciente" and birth_date:
        try:
            date.fromisoformat(birth_date)
        except ValueError:
            conn.close()
            flash("Informe uma data de nascimento válida.")
            return redirect(url_for("clinical.manage_users"))
    try:
        cursor = conn.execute(
            """INSERT INTO usuarios
               (nome, username, email, senha, cpf, telefone, tipo_conta,
                registro_profissional, especialidade)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                name[:100],
                username,
                email,
                generate_password_hash(password),
                cpf,
                request.form.get("telefone", "").strip() or None,
                account_type,
                registration or None,
                specialty or None,
            ),
        )
        user_id = cursor.lastrowid
        if account_type == "paciente":
            conn.execute(
                "INSERT INTO pacientes (usuario_id, data_nascimento) VALUES (?, ?)",
                (user_id, birth_date),
            )
        _audit(
            conn,
            "administracao.usuario_criado",
            patient_user_id=user_id if account_type == "paciente" else None,
            details={"usuario_id": user_id, "tipo_conta": account_type},
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        flash("E-mail, nome de usuário ou CPF já cadastrado.")
        return redirect(url_for("clinical.manage_users"))
    conn.close()
    if account_type == "paciente":
        flash("Paciente cadastrado. O paciente poderá gerar o código familiar em seu próprio perfil.")
    else:
        flash("Conta profissional cadastrada.")
    return redirect(url_for("clinical.manage_users"))


@clinical.route("/admin/usuarios/<int:user_id>", methods=["GET", "POST"])
def edit_user(user_id):
    conn = _connect()
    identity = _identity(conn)
    if not _is_primary_admin(conn, identity):
        conn.close()
        abort(403)
    user = conn.execute(
        "SELECT id, nome, username, email, cpf, telefone, tipo_conta, ativo FROM usuarios WHERE id = ?",
        (user_id,),
    ).fetchone()
    if not user:
        conn.close()
        abort(404)
    if request.method == "GET":
        conn.close()
        return render_template("admin_usuario_detalhe.html", usuario=user)
    name = request.form.get("nome", "").strip()
    username = request.form.get("username", "").strip().lower()
    phone = request.form.get("telefone", "").strip() or None
    cpf = normalize_cpf(request.form.get("cpf", ""))
    try:
        email = validate_email(
            request.form.get("email", "").strip(),
            check_deliverability=False,
        ).normalized.lower()
    except EmailNotValidError:
        conn.close()
        flash("Informe um endereço de e-mail válido.")
        return redirect(url_for("clinical.edit_user", user_id=user_id))
    if not name or not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
        conn.close()
        flash("Informe um nome e um usuário válido.")
        return redirect(url_for("clinical.edit_user", user_id=user_id))
    if current_app.config["CPF_VALIDATION_REQUIRED"] and not is_valid_cpf(cpf):
        conn.close()
        flash("Informe um CPF válido.")
        return redirect(url_for("clinical.edit_user", user_id=user_id))
    principal = conn.execute(
        "SELECT email_principal FROM configuracao_admin WHERE id = 1"
    ).fetchone()
    if (
        user["tipo_conta"] == "admin"
        and principal
        and user["email"].casefold() == principal["email_principal"].casefold()
        and email != user["email"].casefold()
    ):
        conn.close()
        flash("Altere o e-mail principal pelo processo de confirmação do painel administrativo.")
        return redirect(url_for("clinical.edit_user", user_id=user_id))
    try:
        conn.execute(
            "UPDATE usuarios SET nome = ?, username = ?, email = ?, cpf = ?, telefone = ? WHERE id = ?",
            (name[:100], username, email, cpf, phone, user_id),
        )
        _audit(
            conn,
            "administracao.usuario_atualizado",
            patient_user_id=user_id if user["tipo_conta"] == "paciente" else None,
            details={"usuario_id": user_id},
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        flash("E-mail, nome de usuário ou CPF já pertence a outra conta.")
        return redirect(url_for("clinical.edit_user", user_id=user_id))
    conn.close()
    flash("Informações do usuário atualizadas.")
    return redirect(url_for("clinical.manage_users"))


@clinical.route("/admin/codigos-familia", methods=["GET", "POST"])
def manage_family_codes():
    # A emissão é exclusiva do paciente; a rota antiga fica bloqueada por compatibilidade.
    abort(403)


@clinical.route("/admin/email-principal/codigo", methods=["POST"])
def request_primary_admin_email_change():
    conn = _connect()
    identity = _identity(conn)
    if not _is_primary_admin(conn, identity):
        conn.close()
        abort(403)
    try:
        new_email = validate_email(
            request.form.get("email", "").strip(), check_deliverability=False
        ).normalized.lower()
    except EmailNotValidError:
        conn.close()
        flash("Informe um endereço de e-mail válido.")
        return redirect(url_for("admin"))

    settings = conn.execute(
        "SELECT email_principal, codigo_enviado_em FROM configuracao_admin WHERE id = 1"
    ).fetchone()
    if new_email == settings["email_principal"].casefold():
        conn.close()
        flash("O novo e-mail deve ser diferente do atual.")
        return redirect(url_for("admin"))
    registered = conn.execute(
        "SELECT 1 FROM usuarios WHERE lower(email) = ? AND id != ?",
        (new_email, identity["id"]),
    ).fetchone()
    if registered:
        conn.close()
        flash("Esse e-mail já está associado a outra conta.")
        return redirect(url_for("admin"))
    if (
        settings["codigo_enviado_em"]
        and int(time.time()) - settings["codigo_enviado_em"] < ADMIN_EMAIL_CODE_RESEND_DELAY
    ):
        conn.close()
        flash("Aguarde antes de solicitar outro código.")
        return redirect(url_for("admin"))
    if not (current_app.config.get("EMAIL_SENDER") or current_app.config.get("EMAIL_HOST")):
        conn.close()
        flash("O envio de e-mail não está configurado; a alteração não foi iniciada.")
        return redirect(url_for("admin"))

    code = f"{secrets.randbelow(1_000_000):06d}"
    conn.execute(
        "UPDATE configuracao_admin SET email_pendente = ?, codigo_hash = ?, "
        "codigo_expira_em = ?, codigo_tentativas = 0, codigo_enviado_em = ? WHERE id = 1",
        (
            new_email,
            generate_password_hash(code),
            int(time.time()) + ADMIN_EMAIL_CODE_TTL,
            int(time.time()),
        ),
    )
    conn.commit()
    try:
        _deliver_email(
            settings["email_principal"],
            "Código para alterar o e-mail principal do CorpusLab",
            f"Seu código de confirmação é {code}. Ele expira em 10 minutos.",
        )
    except Exception:
        current_app.logger.exception("Falha ao enviar código para alterar e-mail principal")
        conn.execute(
            "UPDATE configuracao_admin SET email_pendente = NULL, codigo_hash = NULL, "
            "codigo_expira_em = NULL, codigo_tentativas = 0, codigo_enviado_em = NULL WHERE id = 1"
        )
        conn.commit()
        conn.close()
        flash("Não foi possível enviar o código. A alteração não foi iniciada.")
        return redirect(url_for("admin"))
    conn.close()
    flash("Enviamos um código ao e-mail principal atual. Ele expira em 10 minutos.")
    return redirect(url_for("admin"))


@clinical.route("/admin/email-principal/confirmar", methods=["POST"])
def confirm_primary_admin_email_change():
    conn = _connect()
    identity = _identity(conn)
    if not _is_primary_admin(conn, identity):
        conn.close()
        abort(403)
    settings = conn.execute(
        "SELECT email_principal, email_pendente, codigo_hash, codigo_expira_em, "
        "codigo_tentativas FROM configuracao_admin WHERE id = 1"
    ).fetchone()
    now = int(time.time())
    code = request.form.get("codigo", "").strip()
    if (
        not settings["codigo_hash"]
        or not settings["email_pendente"]
        or not settings["codigo_expira_em"]
        or settings["codigo_expira_em"] <= now
        or settings["codigo_tentativas"] >= ADMIN_EMAIL_CODE_MAX_ATTEMPTS
    ):
        conn.execute(
            "UPDATE configuracao_admin SET email_pendente = NULL, codigo_hash = NULL, "
            "codigo_expira_em = NULL, codigo_tentativas = 0, codigo_enviado_em = NULL WHERE id = 1"
        )
        conn.commit()
        conn.close()
        flash("O código expirou ou não está mais válido. Solicite outro.")
        return redirect(url_for("admin"))
    if not check_password_hash(settings["codigo_hash"], code):
        attempts = settings["codigo_tentativas"] + 1
        if attempts >= ADMIN_EMAIL_CODE_MAX_ATTEMPTS:
            conn.execute(
                "UPDATE configuracao_admin SET email_pendente = NULL, codigo_hash = NULL, "
                "codigo_expira_em = NULL, codigo_tentativas = 0, codigo_enviado_em = NULL WHERE id = 1"
            )
            message = "Limite de tentativas atingido. Solicite outro código."
        else:
            conn.execute(
                "UPDATE configuracao_admin SET codigo_tentativas = ? WHERE id = 1",
                (attempts,),
            )
            message = "Código inválido."
        conn.commit()
        conn.close()
        flash(message)
        return redirect(url_for("admin"))

    try:
        updated = conn.execute(
            "UPDATE usuarios SET email = ? WHERE id = ? AND tipo_conta = 'admin' "
            "AND lower(email) = ?",
            (settings["email_pendente"], identity["id"], settings["email_principal"].casefold()),
        )
        if updated.rowcount != 1:
            conn.rollback()
            conn.close()
            flash("Não foi possível confirmar a conta administrativa principal.")
            return redirect(url_for("admin"))
        conn.execute(
            "UPDATE configuracao_admin SET email_principal = email_pendente, email_pendente = NULL, "
            "codigo_hash = NULL, codigo_expira_em = NULL, codigo_tentativas = 0, codigo_enviado_em = NULL "
            "WHERE id = 1"
        )
        _audit(conn, "administracao.email_principal_alterado")
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        flash("Esse e-mail já está associado a outra conta.")
        return redirect(url_for("admin"))
    conn.close()
    flash("E-mail principal atualizado.")
    return redirect(url_for("admin"))


@clinical.route("/admin/usuarios/<int:user_id>/pacientes", methods=["POST"])
def assign_patient(user_id):
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "admin":
        conn.close()
        abort(403)
    if _is_primary_admin(conn, identity):
        conn.close()
        abort(403)
    patient_id = request.form.get("paciente_usuario_id", "")
    if not patient_id.isdigit():
        conn.close()
        flash("Selecione um paciente válido.")
        return redirect(url_for("clinical.manage_users"))
    professional = conn.execute(
        "SELECT id FROM usuarios WHERE id = ? AND tipo_conta = 'profissional' AND ativo = 1",
        (user_id,),
    ).fetchone()
    patient = conn.execute(
        "SELECT id FROM usuarios WHERE id = ? AND tipo_conta = 'paciente' AND ativo = 1",
        (int(patient_id),),
    ).fetchone()
    if not professional or not patient:
        conn.close()
        flash("Selecione um profissional e um paciente ativos.")
        return redirect(url_for("clinical.manage_users"))
    conn.execute(
        """INSERT INTO profissional_paciente
           (profissional_usuario_id, paciente_usuario_id, ativo, atribuido_em)
           VALUES (?, ?, 1, ?)
           ON CONFLICT(profissional_usuario_id, paciente_usuario_id) DO UPDATE SET
               ativo = 1, atribuido_em = excluded.atribuido_em""",
        (user_id, int(patient_id), _now()),
    )
    _audit(
        conn,
        "administracao.paciente_atribuido",
        patient_user_id=int(patient_id),
        details={"profissional_usuario_id": user_id},
    )
    conn.commit()
    conn.close()
    flash("Paciente atribuído ao profissional.")
    return redirect(url_for("clinical.manage_users"))


@clinical.route("/admin/usuarios/<int:user_id>/pacientes/<int:patient_id>/revogar", methods=["POST"])
def revoke_patient_assignment(user_id, patient_id):
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "admin":
        conn.close()
        abort(403)
    cursor = conn.execute(
        """UPDATE profissional_paciente SET ativo = 0
           WHERE profissional_usuario_id = ? AND paciente_usuario_id = ? AND ativo = 1""",
        (user_id, patient_id),
    )
    if cursor.rowcount:
        _audit(
            conn,
            "administracao.paciente_atribuicao_revogada",
            patient_user_id=patient_id,
            details={"profissional_usuario_id": user_id},
        )
    conn.commit()
    conn.close()
    flash("Atribuição revogada.")
    return redirect(url_for("clinical.manage_users"))


@clinical.route("/admin/usuarios/<int:user_id>/status", methods=["POST"])
def change_user_status(user_id):
    conn = _connect()
    identity = _identity(conn)
    if not identity or identity["role"] != "admin":
        conn.close()
        abort(403)
    user = conn.execute(
        "SELECT id, tipo_conta, ativo FROM usuarios WHERE id = ?",
        (user_id,),
    ).fetchone()
    if not user:
        conn.close()
        abort(404)
    if user_id == identity["id"]:
        conn.close()
        flash("Não é possível suspender a própria conta.")
        return redirect(url_for("clinical.manage_users"))
    if user["tipo_conta"] == "admin" and user["ativo"]:
        active_admins = conn.execute(
            "SELECT COUNT(*) FROM usuarios WHERE tipo_conta = 'admin' AND ativo = 1"
        ).fetchone()[0]
        if active_admins <= 1:
            conn.close()
            flash("Não é possível suspender o último administrador ativo.")
            return redirect(url_for("clinical.manage_users"))
        principal = conn.execute(
            "SELECT email_principal FROM configuracao_admin WHERE id = 1"
        ).fetchone()
        target_email = conn.execute("SELECT email FROM usuarios WHERE id = ?", (user_id,)).fetchone()[0]
        if principal and target_email.casefold() == principal["email_principal"].casefold():
            conn.close()
            flash("A conta administrativa principal não pode ser suspensa por este painel.")
            return redirect(url_for("clinical.manage_users"))
    new_status = 0 if user["ativo"] else 1
    conn.execute("UPDATE usuarios SET ativo = ? WHERE id = ?", (new_status, user_id))
    _audit(
        conn,
        "administracao.conta_suspensa" if not new_status else "administracao.conta_reativada",
        patient_user_id=user_id if user["tipo_conta"] == "paciente" else None,
        details={"usuario_id": user_id},
    )
    conn.commit()
    conn.close()
    flash("Conta suspensa." if not new_status else "Conta reativada.")
    return redirect(url_for("clinical.manage_users"))


@clinical.route("/admin/relatorios/acessos")
def access_report():
    abort(403)


@clinical.route("/api/hospital/exames", methods=["POST"])
def hospital_sync():
    expected_token = current_app.config.get("HOSPITAL_SYNC_TOKEN")
    supplied_token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    if not expected_token:
        return jsonify(error="Sincronização hospitalar não configurada"), 503
    if not hmac.compare_digest(supplied_token, expected_token):
        return jsonify(error="Não autorizado"), 401
    payload = request.get_json(silent=True) or {}
    required = ("external_id", "patient_email", "tipo", "data_exame", "file_name", "file_base64")
    if any(not payload.get(field) for field in required):
        return jsonify(error="Campos obrigatórios ausentes"), 400
    conn = _connect()
    patient = conn.execute(
        "SELECT u.id FROM usuarios u JOIN pacientes p ON p.usuario_id = u.id WHERE lower(u.email) = lower(?) AND u.ativo = 1",
        (payload["patient_email"],),
    ).fetchone()
    if not patient:
        conn.close()
        return jsonify(error="Paciente não encontrado"), 404
    external_id = str(payload["external_id"]).strip()[:200]
    existing = conn.execute(
        "SELECT e.id, e.hash_arquivo, e.tipo, e.data_exame, e.laudo_cifrado, "
        "e.descricao_cifrada, e.confidencial, p.usuario_id AS paciente_usuario_id "
        "FROM exames e JOIN pacientes p ON p.id = e.paciente_id WHERE e.external_id = ?",
        (external_id,),
    ).fetchone()
    if existing and existing["paciente_usuario_id"] != patient["id"]:
        conn.close()
        return jsonify(error="A referência externa já pertence a outro paciente"), 409
    professional_id = None
    if payload.get("professional_email"):
        professional = conn.execute(
            "SELECT id FROM usuarios WHERE lower(email) = lower(?) AND tipo_conta = 'profissional' AND ativo = 1",
            (payload["professional_email"],),
        ).fetchone()
        if not professional:
            conn.close()
            return jsonify(error="Profissional não encontrado"), 404
        professional_id = professional["id"]
    try:
        content = base64.b64decode(payload["file_base64"], validate=True)
        filename, mime_type = _validate_file(payload["file_name"], content)
        if payload.get("mime_type") and payload["mime_type"] != mime_type:
            raise ValueError("O tipo declarado não corresponde ao arquivo.")
        exam_type = str(payload["tipo"])[:100]
        exam_date = str(payload["data_exame"])
        existing_report = _decrypt_clinical_text(existing["laudo_cifrado"]) if existing else ""
        existing_description = _decrypt_clinical_text(existing["descricao_cifrada"]) if existing else ""
        report = str(payload.get("laudo", "")).strip()[:12000] or (existing_report or None)
        description = str(payload.get("descricao", existing_description)).strip()[:2000]
        requested_confidential = payload.get(
            "confidencial",
            bool(existing["confidencial"]) if existing else False,
        )
        if not isinstance(requested_confidential, bool):
            raise ValueError("O campo confidencial deve ser booleano.")
        confidential = requested_confidential
        if existing:
            confidential = bool(existing["confidencial"]) or requested_confidential
        changed = (
            not existing
            or existing["hash_arquivo"] != hashlib.sha256(content).hexdigest()
            or existing["tipo"] != exam_type
            or existing["data_exame"] != exam_date
            or existing_report != (report or "")
            or existing_description != description
            or bool(existing["confidencial"]) != confidential
        )
        exam_id = _save_exam(
            conn,
            patient["id"],
            professional_id,
            exam_type,
            exam_date,
            description,
            filename,
            mime_type,
            content,
            report=report,
            record_url=payload.get("prontuario_url"),
            external_id=external_id,
            origin="hospital",
            confidential=confidential,
        )
        _audit(conn, "exame.sincronizado_hospital" if changed else "exame.sync_confirmado",
               actor_id=None, patient_user_id=patient["id"], exam_id=exam_id,
               details={"external_id": external_id})
        email = _notify_exam_available(conn, exam_id, patient["id"], exam_type) if changed else None
        conn.commit()
    except (ValueError, sqlite3.IntegrityError) as error:
        conn.rollback()
        conn.close()
        return jsonify(error=str(error)), 400
    conn.close()
    if email:
        _send_notice_safely(email, "Novo exame disponível", "Um novo exame foi sincronizado com sua conta CorpusLab.")
    return jsonify(id=exam_id, status="sincronizado"), 200 if existing else 201