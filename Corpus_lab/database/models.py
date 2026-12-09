"""Modelos de domínio e regras de negócio independentes das rotas Flask."""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from io import BytesIO
from typing import BinaryIO, Callable, Iterable

from werkzeug.security import check_password_hash, generate_password_hash


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Usuario:
    id: int | None
    nome: str
    email: str
    senha: str
    telefone: str | None = None
    tipo_conta: str = "paciente"
    ativo: bool = True
    autenticado: bool = field(default=False, init=False, repr=False)
    notificacoes: list[Notificacao] = field(default_factory=list, init=False, repr=False)

    def login(self, senha: str) -> bool:
        self.autenticado = self.ativo and check_password_hash(self.senha, senha)
        return self.autenticado

    def logout(self) -> None:
        self.autenticado = False

    def recuperar_senha(self, nova_senha: str) -> None:
        if len(nova_senha) < 8:
            raise ValueError("A senha deve ter pelo menos 8 caracteres.")
        self.senha = generate_password_hash(nova_senha)


@dataclass
class LoginAcesso:
    id: int | None = None
    usuario_id: int | None = None
    acao: str = ""
    risco: str = "baixo"
    data_hora: datetime = field(default_factory=_now)

    @classmethod
    def registrar(cls, usuario: Usuario, acao: str, risco: str = "baixo") -> LoginAcesso:
        if not acao:
            raise ValueError("A ação de auditoria é obrigatória.")
        return cls(usuario_id=usuario.id, acao=acao, risco=risco, data_hora=_now())


@dataclass
class Autenticacao2FA:
    codigo: str = ""
    data_validade: datetime | None = None
    validado: bool = False

    def enviar_codigo(
        self,
        usuario: Usuario,
        enviar: Callable[[Usuario, str], None],
        validade: timedelta = timedelta(minutes=10),
    ) -> None:
        # O método de envio é injetado para desacoplar SMS/e-mail do modelo.
        self.codigo = f"{secrets.randbelow(1_000_000):06d}"
        self.data_validade = _now() + validade
        self.validado = False
        enviar(usuario, self.codigo)

    def validar_codigo(self, codigo: str, agora: datetime | None = None) -> bool:
        current_time = agora or _now()
        self.validado = bool(
            self.codigo
            and self.data_validade
            and current_time <= self.data_validade
            and hmac.compare_digest(self.codigo, codigo)
        )
        if self.validado:
            self.codigo = ""
        return self.validado


@dataclass
class Notificacao:
    id: int | None = None
    tipo: str = ""
    mensagem: str = ""
    data_hora: datetime = field(default_factory=_now)
    lida: bool = False
    destinatario_id: int | None = None

    def enviar(self, destinatario: Usuario) -> None:
        self.destinatario_id = destinatario.id
        self.data_hora = _now()
        destinatario.notificacoes.append(self)


@dataclass
class Compartilhamento:
    id: int | None = None
    paciente_id: int | None = None
    responsavel_id: int | None = None
    nivel_permissao: str = "visualizar"
    data_compartilhamento: datetime = field(default_factory=_now)
    status: str = "ativo"
    exame_id: int | None = None

    def definir_permissao(self, nivel: str) -> None:
        if nivel not in {"visualizar", "baixar", "visualizar_baixar"}:
            raise ValueError("Nível de permissão inválido.")
        self.nivel_permissao = nivel
        self.data_compartilhamento = _now()

    def revogar(self) -> None:
        self.status = "revogado"

    def permite(self, acao: str) -> bool:
        if self.status != "ativo":
            return False
        # Visualização e download são permissões separadas e revogáveis.
        permissions = {
            "visualizar": {"visualizar", "visualizar_baixar"},
            "baixar": {"baixar", "visualizar_baixar"},
        }
        return self.nivel_permissao in permissions.get(acao, set())


@dataclass
class TCLE:
    id: int | None = None
    data_assinatura: datetime | None = None
    assinatura_digital: str = ""
    status: str = "pendente"
    versao: str = "1.0"

    def assinar(self, paciente: Paciente, assinatura: str) -> None:
        # A confirmação só é aceita quando o nome digitado coincide com o cadastro.
        if not assinatura.strip() or assinatura.strip().casefold() != paciente.nome.strip().casefold():
            raise ValueError("A assinatura deve corresponder ao nome do paciente.")
        self.assinatura_digital = assinatura.strip()
        self.data_assinatura = _now()
        self.status = "assinado"
        paciente.tcle = self


@dataclass
class Exame:
    id: int | None = None
    tipo: str = ""
    data_realizacao: date = field(default_factory=date.today)
    arquivo: bytes | None = None
    status: str = "disponivel"
    paciente_id: int | None = None
    laudo: Laudo | None = None

    def upload(self, arquivo: bytes | bytearray | BinaryIO) -> None:
        content = arquivo if isinstance(arquivo, (bytes, bytearray)) else arquivo.read()
        if not content:
            raise ValueError("O arquivo do exame não pode estar vazio.")
        self.arquivo = bytes(content)

    def baixar(self) -> bytes:
        if self.arquivo is None:
            raise FileNotFoundError("Este exame não possui arquivo anexado.")
        return self.arquivo


@dataclass
class Laudo:
    id: int | None = None
    conteudo: str = ""
    data_emissao: datetime = field(default_factory=_now)
    medico_responsavel: str = ""

    def anexar_ao_exame(self, exame: Exame) -> None:
        if not self.conteudo.strip():
            raise ValueError("O conteúdo do laudo não pode ficar vazio.")
        self.data_emissao = _now()
        exame.laudo = self

    def atualizar_conteudo(self, conteudo: str) -> None:
        if not conteudo.strip():
            raise ValueError("O conteúdo do laudo não pode ficar vazio.")
        self.conteudo = conteudo.strip()
        self.data_emissao = _now()


@dataclass
class Paciente(Usuario):
    data_nascimento: date | None = None
    estado_clinico: str = ""
    prontuario_eletronico: str = ""
    tcle: TCLE | None = field(default=None, repr=False)
    exames: list[Exame] = field(default_factory=list, repr=False)
    compartilhamentos: list[Compartilhamento] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self.tipo_conta = "paciente"

    def assinar_tcle(self, tcle: TCLE, assinatura: str) -> None:
        tcle.assinar(self, assinatura)

    def compartilhar_acesso_com_familiar(
        self,
        responsavel: Responsavel,
        nivel: str,
        exame: Exame | None = None,
    ) -> Compartilhamento:
        if not self.tcle or self.tcle.status != "assinado":
            raise PermissionError("O TCLE vigente deve estar assinado antes do compartilhamento.")
        share = Compartilhamento(
            paciente_id=self.id,
            responsavel_id=responsavel.id,
            nivel_permissao=nivel,
            exame_id=exame.id if exame else None,
        )
        share.definir_permissao(nivel)
        self.compartilhamentos.append(share)
        responsavel.compartilhamentos.append(share)
        return share

    def revogar_acesso_familiar(self, responsavel: Responsavel, exame: Exame | None = None) -> int:
        revoked = 0
        for share in self.compartilhamentos:
            if share.responsavel_id == responsavel.id and share.exame_id == (exame.id if exame else None):
                if share.status == "ativo":
                    share.revogar()
                    revoked += 1
        return revoked

    def registrar_exame(self, exame: Exame) -> None:
        exame.paciente_id = self.id
        self.exames.append(exame)

    def visualizar_exames(self) -> list[Exame]:
        return list(self.exames)


@dataclass
class Responsavel(Usuario):
    parentesco: str = ""
    nivel_permissao: str = "somente_leitura"
    compartilhamentos: list[Compartilhamento] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self.tipo_conta = "responsavel"

    def visualizar_exames(self, exames: Iterable[Exame]) -> list[Exame]:
        allowed_ids = {
            share.exame_id for share in self.compartilhamentos
            if share.exame_id is not None and share.permite("visualizar")
        }
        return [exam for exam in exames if exam.id in allowed_ids]

    def baixar_exame(self, exame: Exame) -> bytes:
        if not any(share.exame_id == exame.id and share.permite("baixar") for share in self.compartilhamentos):
            raise PermissionError("O paciente não autorizou o download deste exame.")
        return exame.baixar()

    def consultar_historico(self, paciente: Paciente) -> str:
        if not any(share.exame_id is None and share.permite("visualizar") for share in self.compartilhamentos
                   if share.paciente_id == paciente.id):
            raise PermissionError("O paciente não autorizou o acesso ao histórico.")
        return paciente.estado_clinico

    def acompanhar_dashboard(self, paciente: Paciente) -> dict[str, int | str]:
        self.consultar_historico(paciente)
        allowed_ids = {
            share.exame_id for share in self.compartilhamentos
            if share.paciente_id == paciente.id and share.exame_id is not None and share.permite("visualizar")
        }
        return {"paciente": paciente.nome, "exames_compartilhados": len(allowed_ids)}


@dataclass
class ProfissionalSaude(Usuario):
    registro_profissional: str = ""
    especialidade: str = ""
    pacientes: list[Paciente] = field(default_factory=list, repr=False)
    responsaveis: list[Responsavel] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self.tipo_conta = "profissional"

    def cadastrar_paciente(self, paciente: Paciente) -> None:
        if paciente not in self.pacientes:
            self.pacientes.append(paciente)

    def cadastrar_responsavel(self, responsavel: Responsavel) -> None:
        if responsavel not in self.responsaveis:
            self.responsaveis.append(responsavel)

    def registrar_novo_exame(self, paciente: Paciente, exame: Exame) -> None:
        # A atribuição é validada antes de associar o exame ao paciente.
        if paciente not in self.pacientes:
            raise PermissionError("O profissional não possui atribuição para este paciente.")
        paciente.registrar_exame(exame)

    def fazer_upload_exame(self, exame: Exame, arquivo: bytes | bytearray | BinaryIO) -> None:
        exame.upload(arquivo)

    def anexar_laudo_exame(self, exame: Exame, laudo: Laudo) -> None:
        laudo.anexar_ao_exame(exame)

    def atualizar_estado_clinico(self, paciente: Paciente, estado: str, prontuario: str | None = None) -> None:
        if paciente not in self.pacientes:
            raise PermissionError("O profissional não possui atribuição para este paciente.")
        paciente.estado_clinico = estado.strip()
        if prontuario is not None:
            paciente.prontuario_eletronico = prontuario.strip()


@dataclass
class RelatorioAcesso:
    id: int | None = None
    periodo: str = ""
    data_geracao: datetime = field(default_factory=_now)
    registros: list[LoginAcesso] = field(default_factory=list)

    def gerar(
        self,
        registros: Iterable[LoginAcesso],
        inicio: datetime | None = None,
        fim: datetime | None = None,
    ) -> list[LoginAcesso]:
        # Limites inclusivos permitem filtrar um período com início e fim definidos.
        self.registros = [
            record for record in registros
            if (inicio is None or record.data_hora >= inicio)
            and (fim is None or record.data_hora <= fim)
        ]
        self.data_geracao = _now()
        self.periodo = f"{inicio.isoformat() if inicio else 'inicio'} - {fim.isoformat() if fim else 'agora'}"
        return list(self.registros)

    def exportar_pdf(self) -> bytes:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle

        output = BytesIO()
        document = SimpleDocTemplate(output, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm)
        rows = [["Data e hora", "Usuário", "Ação", "Risco"]]
        rows.extend([
            [record.data_hora.isoformat(), str(record.usuario_id or "-"), record.acao, record.risco]
            for record in self.registros
        ])
        table = Table(rows, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#155b8f")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#ccd5dc")),
        ]))
        document.build([table])
        return output.getvalue()


@dataclass
class Administrador(Usuario):
    def __post_init__(self) -> None:
        self.tipo_conta = "admin"

    def gerenciar_usuarios_permissoes(
        self,
        usuario: Usuario,
        tipo_conta: str | None = None,
        ativo: bool | None = None,
    ) -> None:
        if tipo_conta is not None:
            if tipo_conta not in {"paciente", "responsavel", "profissional", "admin"}:
                raise ValueError("Tipo de conta inválido.")
            usuario.tipo_conta = tipo_conta
        if ativo is not None:
            usuario.ativo = ativo

    def auditar_compartilhamentos(self, compartilhamentos: Iterable[Compartilhamento]) -> list[Compartilhamento]:
        return list(compartilhamentos)

    def gerar_relatorio_acessos(
        self,
        registros: Iterable[LoginAcesso],
        inicio: datetime | None = None,
        fim: datetime | None = None,
    ) -> RelatorioAcesso:
        report = RelatorioAcesso()
        report.gerar(registros, inicio, fim)
        return report

    def gerar_relatorio_pdf(self, relatorio: RelatorioAcesso) -> bytes:
        return relatorio.exportar_pdf()


@dataclass
class SistemaHospitalar:
    endpoint: str

    def sincronizar_exames(
        self,
        sincronizador: Callable[[str, Iterable[Exame]], object],
        exames: Iterable[Exame],
    ) -> object:
        if not self.endpoint.startswith("https://"):
            raise ValueError("O endpoint hospitalar deve usar HTTPS.")
        return sincronizador(self.endpoint, exames)