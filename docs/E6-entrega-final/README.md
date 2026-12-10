# CorpusLab

Projeto de finalização de curso para facilitar o acesso seguro de pacientes, familiares e profissionais de saúde a informações relacionadas a pacientes internados.

## Integrantes

- Felipe Cauã Hekavei
- Fernanda Yumi Kitamura
- Luana Pontes

## O que o sistema faz

O CorpusLab é uma aplicação web que permite:

- Gerenciar contas e perfis de pacientes, responsáveis e profissionais.
- Registrar e consultar exames e laudos, com permissões diferentes conforme o perfil e o vínculo profissional.
- Compartilhar com familiares exames não sigilosos, mediante consentimento do paciente.
- Receber notificações e oferecer recuperação de senha e autenticação em dois fatores.
- Integrar sistemas hospitalares por uma API de entrada autenticada.
- Auditar acessos e proteger dados clínicos e arquivos com criptografia.

## Tecnologias

- **Python** e **Flask** para a aplicação web e suas rotas.
- **SQLite** para armazenamento local dos dados.
- **Jinja2**, **HTML** e **CSS** para as páginas e a interface.
- **cryptography (Fernet)** para criptografia de dados clínicos e arquivos.
- **ReportLab** e **Pillow** para gerar PDFs e tratar imagens de exames.
- **pyotp** para autenticação TOTP.
- **SMTP** e **Twilio** como integrações opcionais para e-mail e SMS.

## Instalação e execução local

### Pré-requisitos

- Python 3.10 ou superior (recomendado: Python 3.12).
- `pip`, incluído nas instalações atuais do Python.
- Git, caso ainda não tenha o projeto no computador.

### Passo a passo

No terminal, a partir da pasta raiz do repositório:

```sh
# Opcional: clonar o repositório e entrar na pasta
git clone https://github.com/FelipeCauaHekavei/CorpusLab.git
cd CorpusLab

# Criar e ativar um ambiente virtual
python3 -m venv .venv
source .venv/bin/activate

# Instalar as dependências
python -m pip install --upgrade pip
python -m pip install -r Corpus_lab/requirements.txt

# Definir os dados do administrador inicial antes da primeira execução
export CORPUSLAB_ADMIN_EMAIL="seu-email@exemplo.com"
export CORPUSLAB_ADMIN_USERNAME="admin-principal"
export CORPUSLAB_ADMIN_PASSWORD="defina-uma-senha-forte"

# Iniciar a aplicação
python -m Corpus_lab.app
```

Depois de iniciar, abra [http://localhost:5000](http://localhost:5000) no navegador. A aplicação inicializa o banco SQLite quando necessário. O administrador inicial é criado se a senha estiver configurada e ainda não existir uma conta para o e-mail informado.

No Windows PowerShell, ative o ambiente com `.\.venv\Scripts\Activate.ps1` (use `python` no lugar de `python3`) e defina as variáveis com, por exemplo, `$env:CORPUSLAB_ADMIN_EMAIL = "seu-email@exemplo.com"`.

Para executar os testes automatizados:

```sh
python -m unittest discover -s tests
```

SMTP e Twilio não são necessários para iniciar o servidor, mas devem ser configurados para habilitar o envio de e-mails/SMS, incluindo confirmação de cadastro e alguns métodos de autenticação. Consulte as seções abaixo antes de usar esses recursos ou implantar o sistema.

## Contas e segurança

O cadastro público permite criar perfis de paciente e familiar/responsável. O endereço de e-mail é validado e a conta só é criada após confirmar um código enviado à caixa postal; códigos expiram em 10 minutos e têm limite de tentativas. Configure SMTP para habilitar o cadastro público e a confirmação de troca do e-mail administrativo principal. Profissionais podem cadastrar pacientes e responsáveis; o acesso profissional a prontuários depende de atribuição ativa. Login usa nome de usuário ou e-mail e senha; cinco falhas bloqueiam a conta por 15 minutos, registram auditoria e criam notificação para o usuário, independentemente do IP. A autenticação em dois fatores pode usar TOTP ou código enviado por e-mail/SMS, com expiração e limite de tentativas. Os canais enviados dependem da configuração de SMTP/Twilio. Formulários POST usam token CSRF; a API hospitalar usa autenticação Bearer.

Configure o administrador principal antes de iniciar uma instalação nova:

```sh
export CORPUSLAB_ADMIN_EMAIL="felipecauahekaveii@gmail.com"
export CORPUSLAB_ADMIN_USERNAME="admin-principal"
export CORPUSLAB_ADMIN_PASSWORD=""
```

O administrador é provisionado quando `CORPUSLAB_ADMIN_PASSWORD` está configurada e ainda não existe uma conta para o e-mail principal. Em uma instalação nova, o endereço principal padrão é `felipecauahekaveii@gmail.com`; `CORPUSLAB_ADMIN_EMAIL` pode defini-lo antes da primeira inicialização. Depois, o e-mail fica registrado no banco e só pode ser alterado no painel com um código enviado ao endereço principal atual. O SMTP precisa estar configurado para essa operação. Administradores podem gerenciar contas, mas não podem consultar prontuários, exames ou laudos pela aplicação. O cadastro público não aceita o e-mail principal vigente.
O administrador principal pode cadastrar médicos no painel administrativo, informando nome, usuário, e-mail, registro profissional, especialidade e senha inicial.
Todos os cadastros de pacientes e médicos exigem CPF válido e único. Médicos podem vincular pacientes existentes informando nome completo e CPF.

Para recuperação de senha por e-mail ou SMS, configure SMTP e/ou Twilio. As demais variáveis de ambiente são:

- `CORPUSLAB_SECRET_KEY`: chave secreta Flask, obrigatória em produção.
- `CORPUSLAB_EMAIL_HOST`, `CORPUSLAB_EMAIL_PORT`, `CORPUSLAB_EMAIL_USERNAME`, `CORPUSLAB_EMAIL_PASSWORD`, `CORPUSLAB_EMAIL_FROM` e `CORPUSLAB_EMAIL_USE_TLS`. Use a porta 587 para STARTTLS ou 465 para TLS implícito; se `EMAIL_FROM` não for informado, o endereço de usuário SMTP é usado como remetente.
- `CORPUSLAB_TWILIO_ACCOUNT_SID`, `CORPUSLAB_TWILIO_AUTH_TOKEN` e `CORPUSLAB_TWILIO_FROM_NUMBER`.
- `CORPUSLAB_FILE_ENCRYPTION_KEY`: chave Fernet para criptografia dos arquivos em repouso. Gere uma com `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`, armazene-a em um gerenciador de segredos e mantenha backup seguro. Em desenvolvimento, se omitida, a chave é derivada da `SECRET_KEY`; não use esse modo em produção.
- `CORPUSLAB_HOSPITAL_SYNC_TOKEN`: token Bearer para a API de sincronização hospitalar.


Histórico clínico, informações de prontuário, descrições e laudos também são cifrados com Fernet. Mantenha a chave `CORPUSLAB_FILE_ENCRYPTION_KEY` estável e com backup protegido: sem a chave usada para cifrar os dados, eles não podem ser recuperados. Profissionais com atribuição ativa podem consultar e atualizar dados clínicos; cada consulta e atualização é auditada. Administradores não têm acesso clínico pela aplicação; essa separação não protege contra quem controla o host ou a chave de criptografia. O paciente deve registrar o consentimento do TCLE vigente antes de compartilhar exames. O aceite com nome digitado não substitui uma assinatura eletrônica qualificada nem validação jurídica institucional.

## Exames e compartilhamento

Profissionais com atribuição ativa ao paciente e o próprio paciente podem anexar PDF, PNG ou JPEG de até 16 MB; profissionais também podem registrar laudos. Arquivos, descrições e laudos são cifrados antes de serem gravados no SQLite. Downloads autorizados são entregues em PDF, convertendo imagens quando necessário. Um laudo não sigiloso pode notificar o paciente e pessoas com acesso familiar válido; laudos sigilosos não são compartilhados nem notificam familiares. Listagens aceitam filtros por tipo, data e profissional.

O acesso familiar não exige uma conta: o paciente gera ou troca um código na própria conta e o familiar o informa na página inicial. O código é um segredo bearer; qualquer pessoa que o obtenha pode consultar os exames não sigilosos, portanto deve ser compartilhado com cuidado e rotacionado se houver suspeita de vazamento. Exames e laudos marcados como sigilosos ficam disponíveis somente ao paciente e ao profissional responsável/autor; quando o paciente envia um exame sigiloso, pode selecionar um profissional que já esteja atribuído à sua conta. Administradores não podem gerar códigos nem usar uma sessão administrativa para entrar no portal familiar. Visualizações, downloads, tentativas negadas e laudos são auditados.

Notificações ficam disponíveis em `/notificacoes`; quando SMTP está configurado, também são enviadas por e-mail. E-mail e SMS podem ser usados para recuperação de senha e códigos de 2FA. Cinco tentativas de acesso negado a exames em 15 minutos geram alerta ao paciente.

## Integração hospitalar

O app expõe uma entrada de sincronização autenticada para sistemas hospitalares:

```http
POST /api/hospital/exames
Authorization: Bearer <CORPUSLAB_HOSPITAL_SYNC_TOKEN>
Content-Type: application/json
```

Campos obrigatórios: `external_id`, `patient_email`, `tipo`, `data_exame` (formato `AAAA-MM-DD`), `file_name` e `file_base64`. Campos opcionais: `mime_type`, `descricao`, `laudo`, `professional_email`, `confidencial` (booleano) e `prontuario_url` (somente HTTPS). A API valida e criptografa o arquivo e o texto clínico, registra a origem, cria uma notificação e atualiza registros com o mesmo `external_id`.

Esta implementação fornece uma API de entrada, não uma conexão pronta ou sincronização bidirecional com um produto hospitalar específico. O hospital precisa adaptar seu sistema a esse contrato e acordar autenticação, mapeamento de pacientes e política de prontuário. Sem a documentação/API do hospital não é possível implementar nem certificar a integração real.

## Implantação e LGPD

Bancos SQLite existentes recebem as tabelas e colunas novas na inicialização; textos clínicos legados são cifrados e removidos das colunas antigas. Isso não apaga cópias em backups, journals ou réplicas anteriores. Em produção, use HTTPS, segredos fortes e persistentes, backup protegido da chave Fernet junto com os backups do banco, controle de acesso ao host e política de retenção. A criptografia dos arquivos não substitui criptografia de backups, TLS ou gestão operacional de chaves.

Os controles implementados (consentimento granular, menor privilégio familiar, criptografia de arquivos, auditoria e notificações) ajudam a proteger dados pessoais, mas não constituem certificação de conformidade com a LGPD. A instituição responsável ainda deve definir base legal, retenção, atendimento aos direitos dos titulares, contratos com operadores e resposta a incidentes.
