import base64
import csv
import hashlib
import hmac
import io
import json
import re
import smtplib
import sqlite3
from datetime import date, datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlparse
from xml.sax.saxutils import escape

from cryptography.fernet import Fernet, InvalidToken
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

try:
    from .database.database import get_connection
    from .database.models import (
        Compartilhamento, Exame, Laudo, LoginAcesso, Notificacao, Paciente,
        Responsavel, TCLE, Usuario,
    )
except ImportError:
    from database.database import get_connection
    from database.models import (
        Compartilhamento, Exame, Laudo, LoginAcesso, Notificacao, Paciente,
        Responsavel, TCLE, Usuario,
    )


clinical = Blueprint("clinical", __name__)
MAX_EXAM_SIZE = 16 * 1024 * 1024
ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}


def _connect():
    conn = get_connection(current_app)
    conn.row_factory = sqlite3.Row
    return conn


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _identity(conn):
    user = conn.execute(
        "SELECT id, nome, email, tipo_conta, telefone, ativo FROM usuarios WHERE id = ?",
        (session.get("user_id"),),
    ).fetchone()
    if not user or not user["ativo"]:
        session.clear()
        return None
    role = user["tipo_conta"]
    return {"id": user["id"], "nome": user["nome"], "email": user["email"], "telefone": user["telefone"], "role": role}


@clinical.before_request
def require_login():
    if request.endpoint == "clinical.hospital_sync":
        return None
    if not session.get("user_id"):
        return redirect(url_for("login"))
    conn = _connect()
    active = conn.execute("SELECT ativo FROM usuarios WHERE id = ?", (session["user_id"],)).fetchone()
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
        SELECT e.id, e.tipo, e.descricao, e.data_exame, e.nome_arquivo,
               e.mime_type, e.laudo, e.prontuario_url, e.origem, e.criado_em,
               e.status, p.usuario_id AS paciente_usuario_id, paciente.nome AS paciente_nome,
               profissional.nome AS profissional_nome, laudo.id AS laudo_id,
               laudo.data_emissao AS laudo_data_emissao, autor_laudo.nome AS laudo_medico_nome
        FROM exames e
        JOIN pacientes p ON p.id = e.paciente_id
        JOIN usuarios paciente ON paciente.id = p.usuario_id
        LEFT JOIN usuarios profissional ON profissional.id = e.profissional_id
        LEFT JOIN laudos laudo ON laudo.exame_id = e.id
        LEFT JOIN usuarios autor_laudo ON autor_laudo.id = laudo.medico_responsavel_id
    """


def _get_exam(conn, exam_id):
    return conn.execute(_exam_query() + " WHERE e.id = ?", (exam_id,)).fetchone()


def _can_access(conn, exam, identity, permission="visualizar"):
    if identity["role"] == "admin":
        return True
    if identity["role"] == "profissional":
        assignment = conn.execute(
            "SELECT 1 FROM profissional_paciente WHERE profissional_usuario_id = ? "
            "AND paciente_usuario_id = ? AND ativo = 1",
            (identity["id"], exam["paciente_usuario_id"]),
        ).fetchone()
        return bool(assignment)
    if identity["role"] == "paciente" and exam["paciente_usuario_id"] == identity["id"]:
        return True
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
               filename, mime_type, content, report=None, record_url=None, external_id=None, origin="local"):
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
    encrypted = _fernet().encrypt(domain_exam.arquivo) if domain_exam.arquivo else None
    file_hash = hashlib.sha256(domain_exam.arquivo).hexdigest() if domain_exam.arquivo else None
    if external_id:
        conn.execute(
            """INSERT INTO exames
                (external_id, paciente_id, profissional_id, tipo, descricao, data_exame,
                 nome_arquivo, mime_type, arquivo_cifrado, hash_arquivo, laudo,
                 laudo_profissional_id, prontuario_url, origem)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(external_id) DO UPDATE SET
                    paciente_id = excluded.paciente_id,
                    profissional_id = excluded.profissional_id,
                    tipo = excluded.tipo,
                    descricao = excluded.descricao,
                    data_exame = excluded.data_exame,
                    nome_arquivo = excluded.nome_arquivo,
                    mime_type = excluded.mime_type,
                    arquivo_cifrado = excluded.arquivo_cifrado,
                    hash_arquivo = excluded.hash_arquivo,
                    laudo = COALESCE(excluded.laudo, exames.laudo),
                    laudo_profissional_id = COALESCE(excluded.laudo_profissional_id, exames.laudo_profissional_id),
                    prontuario_url = excluded.prontuario_url,
                    origem = excluded.origem""",
            (external_id, patient["id"], professional_id, exam_type, description, parsed_date.isoformat(),
             filename, mime_type, encrypted, file_hash, report, professional_id if report else None,
             record_url, origin),
        )
        exam_id = conn.execute("SELECT id FROM exames WHERE external_id = ?", (external_id,)).fetchone()[0]
    else:
        cursor = conn.execute(
            """INSERT INTO exames
                (paciente_id, profissional_id, tipo, descricao, data_exame, nome_arquivo,
                 mime_type, arquivo_cifrado, hash_arquivo, laudo, laudo_profissional_id,
                 prontuario_url, origem)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (patient["id"], professional_id, exam_type, description, parsed_date.isoformat(),
             filename, mime_type, encrypted, file_hash, report, professional_id if report else None,
             record_url, origin),
        )
        exam_id = cursor.lastrowid
    if report:
        domain_report = Laudo(conteudo=report, medico_responsavel=str(professional_id or ""))
        domain_report.anexar_ao_exame(domain_exam)
        conn.execute(
            """INSERT INTO laudos (exame_id, conteudo, data_emissao, medico_responsavel_id)
               VALUES (?, ?, ?, ?) ON CONFLICT(exame_id) DO UPDATE SET
               conteudo = excluded.conteudo, data_emissao = excluded.data_emissao,
               medico_responsavel_id = COALESCE(excluded.medico_responsavel_id, laudos.medico_responsavel_id)""",
            (exam_id, domain_report.conteudo, domain_report.data_emissao.isoformat(timespec="seconds"), professional_id),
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
    responsible = conn.execute(
        """SELECT r.id AS responsavel_id, u.nome, u.username, pr.parentesco, pr.consentido_em
           FROM paciente_responsavel pr JOIN pacientes p ON p.id = pr.paciente_id
           JOIN responsaveis r ON r.id = pr.responsavel_id JOIN usuarios u ON u.id = r.usuario_id
           WHERE p.usuario_id = ? AND pr.revogado_em IS NULL ORDER BY pr.consentido_em DESC, u.nome""",
        (identity["id"],),
    ).fetchall()
    conn.close()
    return render_template("perfil_paciente.html", identidade=identity, paciente=patient, responsaveis=responsible)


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
    if identity["role"] != "responsavel":
        conn.close()
        abort(403)
    shared_count = conn.execute(
        "SELECT COUNT(*) FROM compartilhamentos WHERE responsavel_usuario_id = ? "
        "AND pode_visualizar = 1 AND revogado_em IS NULL",
        (identity["id"],),
    ).fetchone()[0]
    unread_count = conn.execute(
        "SELECT COUNT(*) FROM notificacoes WHERE usuario_id = ? AND lida_em IS NULL",
        (identity["id"],),
    ).fetchone()[0]
    patients = conn.execute(
        """SELECT u.id, u.nome, pr.parentesco FROM paciente_responsavel pr
           JOIN responsaveis r ON r.id = pr.responsavel_id
           JOIN pacientes p ON p.id = pr.paciente_id JOIN usuarios u ON u.id = p.usuario_id
           WHERE r.usuario_id = ? AND pr.consentido_em IS NOT NULL AND pr.revogado_em IS NULL
             AND u.ativo = 1 ORDER BY u.nome""",
        (identity["id"],),
    ).fetchall()
    conn.close()
    return render_template("familia_dashboard_dinamico.html", identidade=identity,
                           exames_compartilhados=shared_count, notificacoes_nao_lidas=unread_count,
                           pacientes=patients)


@clinical.route("/familia/pacientes/<int:patient_user_id>")
def family_patient_record(patient_user_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "responsavel":
        conn.close()
        abort(403)
    patient = conn.execute(
        """SELECT u.id, u.nome, p.data_nascimento, p.historico_clinico_cifrado,
                  p.prontuario_informacoes_cifradas,
                  pr.parentesco FROM paciente_responsavel pr
           JOIN responsaveis r ON r.id = pr.responsavel_id JOIN pacientes p ON p.id = pr.paciente_id
           JOIN usuarios u ON u.id = p.usuario_id
           WHERE r.usuario_id = ? AND u.id = ? AND pr.consentido_em IS NOT NULL
             AND pr.revogado_em IS NULL AND u.ativo = 1""",
        (identity["id"], patient_user_id),
    ).fetchone()
    if not patient:
        conn.close()
        abort(403)
    patient = dict(patient)
    patient["historico_clinico"] = _decrypt_clinical_text(patient.pop("historico_clinico_cifrado"))
    patient["prontuario_informacoes"] = _decrypt_clinical_text(patient.pop("prontuario_informacoes_cifradas"))
    _audit(conn, "paciente.dados_clinicos.visualizados", patient_user_id=patient_user_id)
    conn.commit()
    conn.close()
    return render_template("familia_paciente.html", identidade=identity, paciente=patient)


@clinical.route("/profissional")
def professional_dashboard():
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] not in {"profissional", "admin"}:
        conn.close()
        abort(403)
    patients_count = conn.execute(
        "SELECT COUNT(*) FROM profissional_paciente WHERE profissional_usuario_id = ? AND ativo = 1",
        (identity["id"],),
    ).fetchone()[0]
    exams_count = conn.execute(
        "SELECT COUNT(*) FROM exames e JOIN pacientes p ON p.id = e.paciente_id "
        "JOIN profissional_paciente pp ON pp.paciente_usuario_id = p.usuario_id "
        "WHERE pp.profissional_usuario_id = ? AND pp.ativo = 1",
        (identity["id"],),
    ).fetchone()[0]
    patients = conn.execute(
        """SELECT u.id, u.nome, u.email, pp.atribuido_em FROM profissional_paciente pp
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
    password = request.form.get("senha", "")
    if account_type not in {"paciente", "responsavel"} or not all((name, username, email, password)):
        conn.close()
        flash("Preencha todos os campos obrigatórios e selecione um perfil válido.")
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
            "INSERT INTO usuarios (nome, username, email, senha, tipo_conta, telefone) VALUES (?, ?, ?, ?, ?, ?)",
            (name, username, email, generate_password_hash(password), account_type,
             request.form.get("telefone", "").strip() or None),
        )
        user_id = cursor.lastrowid
        if account_type == "paciente":
            patient = conn.execute(
                "INSERT INTO pacientes (usuario_id, data_nascimento) VALUES (?, ?) RETURNING id",
                (user_id, birth_date),
            ).fetchone()
            conn.execute(
                "INSERT INTO profissional_paciente (profissional_usuario_id, paciente_usuario_id) VALUES (?, ?)",
                (identity["id"], user_id),
            )
        else:
            conn.execute("INSERT INTO responsaveis (usuario_id) VALUES (?)", (user_id,))
            patient = None
        _audit(conn, "usuario.criado_por_profissional", patient_user_id=user_id if account_type == "paciente" else None,
               details={"usuario_id": user_id, "tipo_conta": account_type})
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        flash("E-mail ou nome de usuário já cadastrado.")
        return redirect(url_for("clinical.professional_dashboard"))
    conn.close()
    flash("Conta criada. O acesso familiar exige autorização do paciente.")
    return redirect(url_for("clinical.professional_dashboard"))


@clinical.route("/profissional/pacientes/<int:patient_user_id>")
def professional_patient_record(patient_user_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] not in {"profissional", "admin"}:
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

    if request.method == "POST":
        if identity["role"] not in {"paciente", "profissional", "admin"}:
            conn.close()
            abort(403)
        patient_user_id = identity["id"] if identity["role"] == "paciente" else request.form.get("paciente_usuario_id", "")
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
            if identity["role"] == "profissional":
                assigned = conn.execute(
                    "SELECT 1 FROM profissional_paciente WHERE profissional_usuario_id = ? "
                    "AND paciente_usuario_id = ? AND ativo = 1",
                    (identity["id"], int(patient_user_id)),
                ).fetchone()
                if not assigned:
                    raise ValueError("Você não tem atribuição ativa para esse paciente.")
            exam_id = _save_exam(
                conn,
                int(patient_user_id),
                identity["id"] if identity["role"] in {"profissional", "admin"} else None,
                exam_type,
                request.form.get("data_exame", ""),
                request.form.get("descricao", "").strip()[:2000],
                filename,
                mime_type,
                content,
                record_url=request.form.get("prontuario_url"),
            )
            _audit(conn, "exame.criado", patient_user_id=int(patient_user_id), exam_id=exam_id,
                   details={"origem": "local", "tipo": exam_type})
            email = _notify_exam_available(conn, exam_id, int(patient_user_id), exam_type)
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
        requested_patient = request.args.get("paciente_usuario_id", "").strip()
        if requested_patient.isdigit():
            conditions.append("p.usuario_id = ?")
            parameters.append(int(requested_patient))
    else:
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
    sql = _exam_query().replace("e.laudo, e.prontuario_url", "e.laudo, e.prontuario_url")
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY e.data_exame DESC, e.id DESC"
    exams = conn.execute(sql, parameters).fetchall()
    patients = []
    if identity["role"] == "admin":
        patients = conn.execute(
            "SELECT u.id, u.nome FROM usuarios u JOIN pacientes p ON p.usuario_id = u.id WHERE u.ativo = 1 ORDER BY u.nome"
        ).fetchall()
    elif identity["role"] == "profissional":
        patients = conn.execute(
            "SELECT u.id, u.nome FROM usuarios u JOIN profissional_paciente pp "
            "ON pp.paciente_usuario_id = u.id AND pp.profissional_usuario_id = ? AND pp.ativo = 1 "
            "JOIN pacientes p ON p.usuario_id = u.id WHERE u.ativo = 1 ORDER BY u.nome",
            (identity["id"],),
        ).fetchall()
    conn.close()
    return render_template("exames_lista.html", exames=exams, identidade=identity, pacientes=patients)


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
    if identity["role"] != "paciente" or exam["paciente_usuario_id"] != identity["id"]:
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
    if identity["role"] not in {"profissional", "admin"}:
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
    conn.execute("UPDATE exames SET laudo = ?, laudo_profissional_id = ? WHERE id = ?", (report, identity["id"], exam_id))
    conn.execute(
          """INSERT INTO laudos (exame_id, conteudo, data_emissao, medico_responsavel_id)
              VALUES (?, ?, ?, ?) ON CONFLICT(exame_id) DO UPDATE SET
              conteudo = excluded.conteudo, data_emissao = excluded.data_emissao,
              medico_responsavel_id = excluded.medico_responsavel_id""",
          (exam_id, domain_report.conteudo, domain_report.data_emissao.strftime("%Y-%m-%d %H:%M:%S"), identity["id"]),
    )
    _audit(conn, "laudo.anexado", patient_user_id=exam["paciente_usuario_id"], exam_id=exam_id)
    notice_message = "Um profissional adicionou um laudo a um exame compartilhado com você."
    _notify(conn, exam["paciente_usuario_id"], "laudo_disponivel", "Um profissional adicionou um laudo a um exame.", exam_id)
    patient_email = conn.execute("SELECT email FROM usuarios WHERE id = ?", (exam["paciente_usuario_id"],)).fetchone()[0]
    family_recipients = conn.execute(
        """SELECT u.id, u.email FROM compartilhamentos c JOIN usuarios u ON u.id = c.responsavel_usuario_id
           WHERE c.exame_id = ? AND c.pode_visualizar = 1 AND c.revogado_em IS NULL AND u.ativo = 1""",
        (exam_id,),
    ).fetchall()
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
    if identity["role"] not in {"profissional", "admin"}:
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
    if identity["role"] != "admin":
        conn.close()
        abort(403)
    if request.method == "POST":
        nome = request.form.get("nome", "").strip()
        username = request.form.get("username", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")
        registration = request.form.get("registro_profissional", "").strip()
        specialty = request.form.get("especialidade", "").strip()
        if not all((nome, username, email, senha, registration, specialty)):
            conn.close()
            flash("Preencha todos os campos do profissional.")
            return redirect(url_for("clinical.manage_users"))
        try:
            cursor = conn.execute(
                "INSERT INTO usuarios (nome, username, email, senha, tipo_conta, registro_profissional, especialidade) "
                "VALUES (?, ?, ?, ?, 'profissional', ?, ?)",
                (nome, username, email, generate_password_hash(senha), registration, specialty),
            )
            _audit(conn, "usuario.profissional_criado", details={"usuario_id": cursor.lastrowid})
            conn.commit()
            flash("Conta profissional criada.")
        except sqlite3.IntegrityError:
            conn.rollback()
            flash("E-mail ou usuário já cadastrado.")
        conn.close()
        return redirect(url_for("clinical.manage_users"))
    users = conn.execute(
        "SELECT id, nome, username, email, tipo_conta, ativo, registro_profissional, especialidade "
        "FROM usuarios ORDER BY nome"
    ).fetchall()
    patients = conn.execute(
        "SELECT u.id, u.nome FROM usuarios u JOIN pacientes p ON p.usuario_id = u.id WHERE u.ativo = 1 ORDER BY u.nome"
    ).fetchall()
    assignments = conn.execute(
        "SELECT pp.profissional_usuario_id, pp.paciente_usuario_id, profissional.nome AS profissional_nome, "
        "paciente.nome AS paciente_nome FROM profissional_paciente pp "
        "JOIN usuarios profissional ON profissional.id = pp.profissional_usuario_id "
        "JOIN usuarios paciente ON paciente.id = pp.paciente_usuario_id "
        "WHERE pp.ativo = 1 ORDER BY profissional.nome, paciente.nome"
    ).fetchall()
    conn.close()
    return render_template("admin_usuarios_dinamico.html", usuarios=users, pacientes=patients, atribuicoes=assignments)


@clinical.route("/admin/usuarios/<int:user_id>/pacientes", methods=["POST"])
def assign_patient(user_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "admin":
        conn.close()
        abort(403)
    patient_id = request.form.get("paciente_usuario_id", "")
    professional = conn.execute(
        "SELECT id FROM usuarios WHERE id = ? AND tipo_conta = 'profissional' AND ativo = 1", (user_id,)
    ).fetchone()
    patient = conn.execute(
        "SELECT u.id FROM usuarios u JOIN pacientes p ON p.usuario_id = u.id WHERE u.id = ? AND u.ativo = 1",
        (patient_id,),
    ).fetchone()
    if not professional or not patient:
        conn.close()
        abort(400)
    conn.execute(
        """INSERT INTO profissional_paciente (profissional_usuario_id, paciente_usuario_id, ativo, atribuido_em)
           VALUES (?, ?, 1, ?) ON CONFLICT(profissional_usuario_id, paciente_usuario_id)
           DO UPDATE SET ativo = 1, atribuido_em = excluded.atribuido_em""",
        (user_id, patient["id"], _now()),
    )
    _audit(conn, "permissao.profissional_paciente.criada", details={"profissional_id": user_id, "paciente_id": patient["id"]})
    conn.commit()
    conn.close()
    flash("Atribuição de paciente concedida ao profissional.")
    return redirect(url_for("clinical.manage_users"))


@clinical.route("/admin/usuarios/<int:user_id>/pacientes/<int:patient_id>/revogar", methods=["POST"])
def revoke_patient_assignment(user_id, patient_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "admin":
        conn.close()
        abort(403)
    cursor = conn.execute(
        "UPDATE profissional_paciente SET ativo = 0 WHERE profissional_usuario_id = ? AND paciente_usuario_id = ? AND ativo = 1",
        (user_id, patient_id),
    )
    if cursor.rowcount:
        _audit(conn, "permissao.profissional_paciente.revogada", details={"profissional_id": user_id, "paciente_id": patient_id})
    conn.commit()
    conn.close()
    return redirect(url_for("clinical.manage_users"))


@clinical.route("/admin/usuarios/<int:user_id>/status", methods=["POST"])
def change_user_status(user_id):
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "admin" or identity["id"] == user_id:
        conn.close()
        abort(403)
    target = conn.execute("SELECT ativo, tipo_conta FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not target:
        conn.close()
        abort(404)
    active = 0 if target["ativo"] else 1
    conn.execute("UPDATE usuarios SET ativo = ? WHERE id = ?", (active, user_id))
    _audit(conn, "usuario.status_alterado", details={"usuario_id": user_id, "ativo": bool(active)})
    conn.commit()
    conn.close()
    flash("Conta atualizada.")
    return redirect(url_for("clinical.manage_users"))


@clinical.route("/admin/relatorios/acessos")
def access_report():
    conn = _connect()
    identity = _identity(conn)
    if identity["role"] != "admin":
        conn.close()
        abort(403)
    action_filter = request.args.get("acao", "").strip()
    conditions = []
    parameters = []
    if action_filter:
        conditions.append("a.acao = ?")
        parameters.append(action_filter)
    start_date = request.args.get("inicio", "").strip()
    end_date = request.args.get("fim", "").strip()
    for value, operator in ((start_date, ">="), (end_date, "<=")):
        if value:
            try:
                date.fromisoformat(value)
            except ValueError:
                conn.close()
                abort(400)
            conditions.append(f"date(a.criado_em) {operator} date(?)")
            parameters.append(value)
    _audit(conn, "relatorio.acessos.consultado")
    sql = """SELECT a.id, a.criado_em, a.acao, ator.nome AS ator_nome,
                    paciente.nome AS paciente_nome, a.exame_id, a.ip, a.risco, a.detalhes
             FROM auditoria a
             LEFT JOIN usuarios ator ON ator.id = a.ator_id
             LEFT JOIN usuarios paciente ON paciente.id = a.paciente_usuario_id"""
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY a.criado_em DESC LIMIT 1000"
    rows = conn.execute(sql, parameters).fetchall()
    if request.args.get("formato") == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(("id", "data_hora", "acao", "ator", "paciente", "exame_id", "ip", "risco", "detalhes"))
        writer.writerows(tuple(row) for row in rows)
        conn.commit()
        conn.close()
        response = make_response(output.getvalue())
        response.headers["Content-Type"] = "text/csv; charset=utf-8"
        response.headers["Content-Disposition"] = "attachment; filename=relatorio-acessos.csv"
        return response
    if request.args.get("formato") == "pdf":
        output = io.BytesIO()
        document = SimpleDocTemplate(
            output, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm,
            topMargin=12 * mm, bottomMargin=12 * mm,
        )
        styles = getSampleStyleSheet()
        body = styles["BodyText"]
        body.fontSize = 7
        body.leading = 9
        cells = [["ID", "Data e hora", "Ação", "Ator", "Paciente", "Exame", "IP", "Risco", "Detalhes"]]
        for row in rows:
            cells.append([
                Paragraph(escape(str(value if value is not None else "-")), body)
                for value in tuple(row)
            ])
        widths_mm = (8, 27, 35, 32, 32, 14, 28, 15, 60)
        table = Table(cells, repeatRows=1, colWidths=[width * mm for width in widths_mm])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#155b8f")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#ccd5dc")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f8")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        document.build([
            Paragraph("Relatório de auditoria de acessos", styles["Title"]),
            Spacer(1, 5 * mm),
            table,
        ])
        conn.commit()
        conn.close()
        response = make_response(output.getvalue())
        response.headers["Content-Type"] = "application/pdf"
        response.headers["Content-Disposition"] = "attachment; filename=relatorio-acessos.pdf"
        return response
    shares = conn.execute(
        """SELECT c.id, c.consentido_em, c.revogado_em, c.pode_visualizar, c.pode_baixar,
                  paciente.nome AS paciente_nome, responsavel.nome AS responsavel_nome, c.exame_id
           FROM compartilhamentos c
           JOIN usuarios paciente ON paciente.id = c.paciente_usuario_id
           JOIN usuarios responsavel ON responsavel.id = c.responsavel_usuario_id
           ORDER BY c.consentido_em DESC LIMIT 500"""
    ).fetchall()
    conn.commit()
    conn.close()
    return render_template("admin_auditoria.html", registros=rows, compartilhamentos=shares)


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
        "SELECT e.id, e.hash_arquivo, e.tipo, e.data_exame, e.laudo, p.usuario_id AS paciente_usuario_id "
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
        report = str(payload.get("laudo", ""))[:12000] or (existing["laudo"] if existing else None)
        changed = (
            not existing
            or existing["hash_arquivo"] != hashlib.sha256(content).hexdigest()
            or existing["tipo"] != exam_type
            or existing["data_exame"] != exam_date
            or existing["laudo"] != report
        )
        exam_id = _save_exam(
            conn,
            patient["id"],
            professional_id,
            exam_type,
            exam_date,
            str(payload.get("descricao", ""))[:2000],
            filename,
            mime_type,
            content,
            report=report,
            record_url=payload.get("prontuario_url"),
            external_id=external_id,
            origin="hospital",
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