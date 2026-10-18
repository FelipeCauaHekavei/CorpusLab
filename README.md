# CorpusLab
Projeto de finalização de curso, sistema para acompanhantes e familiares terem acesso a informações de pacientes internados

## Contas e segurança

O cadastro público permite criar perfis de paciente e familiar/responsável. O endereço de e-mail é validado e a conta só é criada após confirmar um código enviado à caixa postal; códigos expiram em 10 minutos e têm limite de tentativas. Configure SMTP para habilitar o cadastro público. Profissionais podem cadastrar pacientes e responsáveis; profissionais provisionados por administrador também podem receber pacientes atribuídos. Acesso profissional a prontuários depende de atribuição ativa. Login usa nome de usuário ou e-mail e senha; cinco falhas bloqueiam a conta por 15 minutos, registram auditoria e criam notificação para o usuário, independentemente do IP. A autenticação em dois fatores pode usar TOTP ou código enviado por e-mail/SMS, com expiração e limite de tentativas. Os canais enviados dependem da configuração de SMTP/Twilio. Formulários POST usam token CSRF; a API hospitalar usa autenticação Bearer.

Configure o primeiro administrador antes de iniciar uma instalação nova:

```sh
export CORPUSLAB_ADMIN_EMAIL="admin@exemplo.com"
export CORPUSLAB_ADMIN_USERNAME="admin"
export CORPUSLAB_ADMIN_PASSWORD="uma-senha-forte-e-unica"
```

As credenciais são usadas para criar o administrador caso ele ainda não exista. O cadastro público não aceita o e-mail administrativo configurado.

Para recuperação de senha por e-mail ou SMS, configure SMTP e/ou Twilio. As demais variáveis de ambiente são:

- `CORPUSLAB_SECRET_KEY`: chave secreta Flask, obrigatória em produção.
- `CORPUSLAB_EMAIL_HOST`, `CORPUSLAB_EMAIL_PORT`, `CORPUSLAB_EMAIL_USERNAME`, `CORPUSLAB_EMAIL_PASSWORD`, `CORPUSLAB_EMAIL_FROM` e `CORPUSLAB_EMAIL_USE_TLS`.
- `CORPUSLAB_TWILIO_ACCOUNT_SID`, `CORPUSLAB_TWILIO_AUTH_TOKEN` e `CORPUSLAB_TWILIO_FROM_NUMBER`.
- `CORPUSLAB_FILE_ENCRYPTION_KEY`: chave Fernet para criptografia dos arquivos em repouso. Gere uma com `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`, armazene-a em um gerenciador de segredos e mantenha backup seguro. Em desenvolvimento, se omitida, a chave é derivada da `SECRET_KEY`; não use esse modo em produção.
- `CORPUSLAB_HOSPITAL_SYNC_TOKEN`: token Bearer para a API de sincronização hospitalar.

O histórico clínico e as informações de prontuário também são cifrados com Fernet. Mantenha a chave `CORPUSLAB_FILE_ENCRYPTION_KEY` estável e com backup protegido: sem a chave usada para cifrar os dados, eles não podem ser recuperados. Profissionais com atribuição ativa podem atualizar os dados clínicos do paciente; cada consulta e atualização é auditada. O paciente deve registrar o consentimento do TCLE vigente antes de autorizar acesso familiar ou compartilhar exames. O aceite com nome digitado não substitui uma assinatura eletrônica qualificada nem validação jurídica institucional. O relatório administrativo de auditoria pode ser filtrado por data e exportado em CSV ou PDF.

## Exames e compartilhamento

Pacientes podem enviar PDF, PNG ou JPEG de até 16 MB. Profissionais cadastrados pelo administrador também podem registrar exames para pacientes e anexar laudos. Os arquivos são criptografados com Fernet antes de serem gravados no SQLite; a chave não fica no banco. Downloads são entregues em PDF, convertendo imagens quando necessário. Um novo laudo notifica o paciente e os familiares que ainda têm acesso de visualização ao exame. Listagens aceitam filtros por tipo, data e profissional.

O paciente compartilha cada exame com uma conta de familiar/responsável por nome de usuário ou e-mail, escolhe visualização e download separadamente e pode revogar a autorização. O TCLE vigente é obrigatório antes de compartilhar. Cada concessão registra o consentimento explícito. A família vê apenas exames compartilhados; download depende de permissão própria. O sistema registra visualizações, downloads, tentativas negadas, laudos, alterações de compartilhamento e atividades administrativas em `/admin/relatorios/acessos`. O relatório pode ser filtrado por período e exportado em CSV ou PDF.

Notificações ficam disponíveis em `/notificacoes`; quando SMTP está configurado, também são enviadas por e-mail. E-mail e SMS podem ser usados para recuperação de senha e códigos de 2FA. Cinco tentativas de acesso negado a exames em 15 minutos geram alerta ao paciente.

## Integração hospitalar

O app expõe uma entrada de sincronização autenticada para sistemas hospitalares:

```http
POST /api/hospital/exames
Authorization: Bearer <CORPUSLAB_HOSPITAL_SYNC_TOKEN>
Content-Type: application/json
```

Campos obrigatórios: `external_id`, `patient_email`, `tipo`, `data_exame` (formato `AAAA-MM-DD`), `file_name` e `file_base64`. Campos opcionais: `mime_type`, `descricao`, `laudo`, `professional_email` e `prontuario_url` (somente HTTPS). A API valida e criptografa o arquivo, registra a origem, cria uma notificação e atualiza registros com o mesmo `external_id`.

Esta implementação fornece uma API de entrada, não uma conexão pronta ou sincronização bidirecional com um produto hospitalar específico. O hospital precisa adaptar seu sistema a esse contrato e acordar autenticação, mapeamento de pacientes e política de prontuário. Sem a documentação/API do hospital não é possível implementar nem certificar a integração real.

## Implantação e LGPD

Bancos SQLite existentes recebem as tabelas e colunas novas na inicialização. Em produção, use HTTPS, segredos fortes e persistentes, backup protegido da chave Fernet junto com os backups do banco, controle de acesso ao host e política de retenção. A criptografia dos arquivos não substitui criptografia de backups, TLS ou gestão operacional de chaves.

Os controles implementados (consentimento granular, menor privilégio familiar, criptografia de arquivos, auditoria e notificações) ajudam a proteger dados pessoais, mas não constituem certificação de conformidade com a LGPD. A instituição responsável ainda deve definir base legal, retenção, atendimento aos direitos dos titulares, contratos com operadores e resposta a incidentes.
