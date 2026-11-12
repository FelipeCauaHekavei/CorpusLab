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
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(app=None):
    conn = get_connection(app)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            senha TEXT NOT NULL,
            username TEXT,
            telefone TEXT,
            tipo_conta TEXT NOT NULL DEFAULT 'paciente',
            totp_secret TEXT,
            totp_ativo INTEGER NOT NULL DEFAULT 0,
            tentativas_login INTEGER NOT NULL DEFAULT 0,
            bloqueado_ate INTEGER,
            ativo INTEGER NOT NULL DEFAULT 1
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS configuracao_admin (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            email_principal TEXT NOT NULL,
            email_pendente TEXT,
            codigo_hash TEXT,
            codigo_expira_em INTEGER,
            codigo_tentativas INTEGER NOT NULL DEFAULT 0,
            codigo_enviado_em INTEGER
        )
        """
    )
    email_principal = (
        (app.config.get("ADMIN_EMAIL") or "felipecauahekaveii@gmail.com")
        if app is not None
        else "felipecauahekaveii@gmail.com"
    )
    cursor.execute(
        "INSERT OR IGNORE INTO configuracao_admin (id, email_principal) VALUES (1, ?)",
        (email_principal.strip().lower(),),
    )
    colunas = {linha[1] for linha in cursor.execute("PRAGMA table_info(usuarios)")}
    for nome, definicao in (
        ("username", "TEXT"),
        ("telefone", "TEXT"),
        ("tipo_conta", "TEXT NOT NULL DEFAULT 'paciente'"),
        ("totp_secret", "TEXT"),
        ("totp_ativo", "INTEGER NOT NULL DEFAULT 0"),
        ("tentativas_login", "INTEGER NOT NULL DEFAULT 0"),
        ("bloqueado_ate", "INTEGER"),
        ("ativo", "INTEGER NOT NULL DEFAULT 1"),
        ("registro_profissional", "TEXT"),
        ("especialidade", "TEXT"),
        ("two_factor_method", "TEXT NOT NULL DEFAULT 'totp'"),
    ):
        if nome not in colunas:
            cursor.execute(f"ALTER TABLE usuarios ADD COLUMN {nome} {definicao}")

    usuarios_sem_nome = cursor.execute(
        "SELECT id, email FROM usuarios WHERE username IS NULL OR username = ''"
    ).fetchall()
    for usuario_id, email in usuarios_sem_nome:
        base = "".join(caractere for caractere in email.partition("@")[0].lower() if caractere.isalnum()) or "usuario"
        username = base
        sufixo = 1
        while cursor.execute("SELECT 1 FROM usuarios WHERE username = ?", (username,)).fetchone():
            username = f"{base}{sufixo}"
            sufixo += 1
        cursor.execute("UPDATE usuarios SET username = ? WHERE id = ?", (username, usuario_id))

    cursor.execute("UPDATE usuarios SET tipo_conta = 'admin' WHERE lower(email) = 'admin@exemplo.com'")
    cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_usuarios_username ON usuarios(username)")
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS pacientes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL UNIQUE REFERENCES usuarios(id) ON DELETE CASCADE,
            data_nascimento TEXT,
            historico_clinico_cifrado BLOB,
            prontuario_informacoes_cifradas BLOB
        )
        """
    )
    colunas_pacientes = {linha[1] for linha in cursor.execute("PRAGMA table_info(pacientes)")}
    for nome in ("historico_clinico_cifrado", "prontuario_informacoes_cifradas"):
        if nome not in colunas_pacientes:
            cursor.execute(f"ALTER TABLE pacientes ADD COLUMN {nome} BLOB")
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS responsaveis (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL UNIQUE REFERENCES usuarios(id) ON DELETE CASCADE
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS paciente_responsavel (
            paciente_id INTEGER NOT NULL REFERENCES pacientes(id) ON DELETE CASCADE,
            responsavel_id INTEGER NOT NULL REFERENCES responsaveis(id) ON DELETE CASCADE,
            parentesco TEXT,
            consentido_em TEXT,
            revogado_em TEXT,
            PRIMARY KEY (paciente_id, responsavel_id)
        )
        """
    )
    colunas_vinculo = {linha[1] for linha in cursor.execute("PRAGMA table_info(paciente_responsavel)")}
    for nome in ("consentido_em", "revogado_em"):
        if nome not in colunas_vinculo:
            cursor.execute(f"ALTER TABLE paciente_responsavel ADD COLUMN {nome} TEXT")
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS tcles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            paciente_usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
            versao TEXT NOT NULL,
            termo TEXT NOT NULL,
            assinatura_digital TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'assinado',
            data_assinatura TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS codigos_recuperacao (
            usuario_id INTEGER PRIMARY KEY REFERENCES usuarios(id) ON DELETE CASCADE,
            codigo_hash TEXT NOT NULL,
            expira_em INTEGER NOT NULL,
            tentativas INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS codigos_2fa (
            usuario_id INTEGER PRIMARY KEY REFERENCES usuarios(id) ON DELETE CASCADE,
            codigo_hash TEXT NOT NULL,
            canal TEXT NOT NULL,
            expira_em INTEGER NOT NULL,
            tentativas INTEGER NOT NULL DEFAULT 0,
            enviado_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS verificacoes_email (
            email TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            nome TEXT NOT NULL,
            senha_hash TEXT NOT NULL,
            telefone TEXT,
            tipo_conta TEXT NOT NULL,
            data_nascimento TEXT,
            paciente_id INTEGER,
            parentesco TEXT,
            codigo_hash TEXT NOT NULL,
            expira_em INTEGER NOT NULL,
            tentativas INTEGER NOT NULL DEFAULT 0,
            criada_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS exames (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            external_id TEXT UNIQUE,
            paciente_id INTEGER NOT NULL REFERENCES pacientes(id) ON DELETE CASCADE,
            profissional_id INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
            tipo TEXT NOT NULL,
            descricao TEXT,
            data_exame TEXT NOT NULL,
            nome_arquivo TEXT,
            mime_type TEXT,
            arquivo_cifrado BLOB,
            hash_arquivo TEXT,
            laudo TEXT,
            laudo_profissional_id INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
            status TEXT NOT NULL DEFAULT 'disponivel',
            prontuario_url TEXT,
            origem TEXT NOT NULL DEFAULT 'local',
            criado_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    colunas_exames = {linha[1] for linha in cursor.execute("PRAGMA table_info(exames)")}
    if "status" not in colunas_exames:
        cursor.execute("ALTER TABLE exames ADD COLUMN status TEXT NOT NULL DEFAULT 'disponivel'")
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS laudos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            exame_id INTEGER NOT NULL UNIQUE REFERENCES exames(id) ON DELETE CASCADE,
            conteudo TEXT NOT NULL,
            data_emissao TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            medico_responsavel_id INTEGER REFERENCES usuarios(id) ON DELETE SET NULL
        )
        """
    )
    cursor.execute(
        """INSERT OR IGNORE INTO laudos (exame_id, conteudo, medico_responsavel_id)
           SELECT id, laudo, laudo_profissional_id FROM exames
           WHERE laudo IS NOT NULL AND trim(laudo) != ''"""
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS compartilhamentos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            exame_id INTEGER NOT NULL REFERENCES exames(id) ON DELETE CASCADE,
            paciente_usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
            responsavel_usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
            pode_visualizar INTEGER NOT NULL DEFAULT 1,
            pode_baixar INTEGER NOT NULL DEFAULT 0,
            consentido_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            revogado_em TEXT,
            UNIQUE (exame_id, responsavel_usuario_id)
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS profissional_paciente (
            profissional_usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
            paciente_usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
            ativo INTEGER NOT NULL DEFAULT 1,
            atribuido_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (profissional_usuario_id, paciente_usuario_id)
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS auditoria (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ator_id INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
            paciente_usuario_id INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
            exame_id INTEGER REFERENCES exames(id) ON DELETE SET NULL,
            acao TEXT NOT NULL,
            detalhes TEXT,
            ip TEXT,
            risco TEXT NOT NULL DEFAULT 'baixo',
            criado_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    colunas_auditoria = {linha[1] for linha in cursor.execute("PRAGMA table_info(auditoria)")}
    if "risco" not in colunas_auditoria:
        cursor.execute("ALTER TABLE auditoria ADD COLUMN risco TEXT NOT NULL DEFAULT 'baixo'")
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS notificacoes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
            tipo TEXT NOT NULL,
            mensagem TEXT NOT NULL,
            exame_id INTEGER REFERENCES exames(id) ON DELETE SET NULL,
            lida_em TEXT,
            criada_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS bloqueios_login (
            chave TEXT PRIMARY KEY,
            tentativas INTEGER NOT NULL DEFAULT 0,
            bloqueado_ate INTEGER
        )
        """
    )
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_exames_paciente_data ON exames(paciente_id, data_exame DESC)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_compartilhamentos_responsavel ON compartilhamentos(responsavel_usuario_id, revogado_em)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_profissional_paciente ON profissional_paciente(profissional_usuario_id, ativo)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_auditoria_criado ON auditoria(criado_em DESC)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_notificacoes_usuario ON notificacoes(usuario_id, lida_em, criada_em DESC)")
    colunas_codigo = {linha[1] for linha in cursor.execute("PRAGMA table_info(codigos_recuperacao)")}
    if "tentativas" not in colunas_codigo:
        cursor.execute(
            "ALTER TABLE codigos_recuperacao ADD COLUMN tentativas INTEGER NOT NULL DEFAULT 0"
        )
    cursor.execute(
        """
        INSERT OR IGNORE INTO pacientes (usuario_id)
        SELECT id FROM usuarios WHERE tipo_conta = 'paciente'
        """
    )
    conn.commit()
    conn.close()


# Funções utilitárias para manipular usuários no banco.
def listar_usuarios(app=None):
    conn = get_connection(app)
    cursor = conn.cursor()
    cursor.execute("SELECT id, nome, email FROM usuarios ORDER BY id")
    usuarios = cursor.fetchall()
    conn.close()
    return usuarios


def adicionar_usuario(nome, email, senha_hash):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO usuarios (nome, email, senha) VALUES (?, ?, ?)",
        (nome, email, senha_hash),
    )
    conn.commit()
    conn.close()


def atualizar_usuario(usuario_id, nome, email):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE usuarios SET nome = ?, email = ? WHERE id = ?",
        (nome, email, usuario_id),
    )
    conn.commit()
    conn.close()


def remover_usuario(usuario_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM usuarios WHERE id = ?", (usuario_id,))
    conn.commit()
    conn.close()
