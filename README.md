# CorpusLab
Projeto de finalização de curso, sistema para acompanhantes e familiares terem acesso a informações de pacientes internados

## Contas e segurança

O cadastro público permite criar perfis de paciente e familiar/responsável. O endereço de e-mail é validado e a conta só é criada após confirmar um código enviado à caixa postal; códigos expiram em 10 minutos e têm limite de tentativas. Configure SMTP para habilitar o cadastro público e a confirmação de troca do e-mail administrativo principal. Profissionais podem cadastrar pacientes e responsáveis; o acesso profissional a prontuários depende de atribuição ativa. Login usa nome de usuário ou e-mail e senha; cinco falhas bloqueiam a conta por 15 minutos, registram auditoria e criam notificação para o usuário, independentemente do IP. A autenticação em dois fatores pode usar TOTP ou código enviado por e-mail/SMS, com expiração e limite de tentativas. Os canais enviados dependem da configuração de SMTP/Twilio. Formulários POST usam token CSRF; a API hospitalar usa autenticação Bearer.

Configure o administrador principal antes de iniciar uma instalação nova:

```sh
export CORPUSLAB_ADMIN_EMAIL="felipecauahekaveii@gmail.com"
export CORPUSLAB_ADMIN_USERNAME="admin-principal"
export CORPUSLAB_ADMIN_PASSWORD="uma-senha-forte-e-unica"
```

O administrador é provisionado quando `CORPUSLAB_ADMIN_PASSWORD` está configurada e ainda não existe uma conta para o e-mail principal. Em uma instalação nova, o endereço principal padrão é `felipecauahekaveii@gmail.com`; `CORPUSLAB_ADMIN_EMAIL` pode defini-lo antes da primeira inicialização. Depois, o e-mail fica registrado no banco e só pode ser alterado no painel com um código enviado ao endereço principal atual. O SMTP precisa estar configurado para essa operação. O administrador principal pode criar contas de suporte; elas não têm acesso a pacientes, prontuários, exames ou relatórios com dados pessoais. O próprio administrador principal também não pode acessar esses dados. O cadastro público não aceita o e-mail principal vigente.

Para recuperação de senha por e-mail ou SMS, configure SMTP e/ou Twilio. As demais variáveis de ambiente são:

- `CORPUSLAB_SECRET_KEY`: chave secreta Flask, obrigatória em produção.
- `CORPUSLAB_EMAIL_HOST`, `CORPUSLAB_EMAIL_PORT`, `CORPUSLAB_EMAIL_USERNAME`, `CORPUSLAB_EMAIL_PASSWORD`, `CORPUSLAB_EMAIL_FROM` e `CORPUSLAB_EMAIL_USE_TLS`. Use a porta 587 para STARTTLS ou 465 para TLS implícito; se `EMAIL_FROM` não for informado, o endereço de usuário SMTP é usado como remetente.
- `CORPUSLAB_TWILIO_ACCOUNT_SID`, `CORPUSLAB_TWILIO_AUTH_TOKEN` e `CORPUSLAB_TWILIO_FROM_NUMBER`.
- `CORPUSLAB_FILE_ENCRYPTION_KEY`: chave Fernet para criptografia dos arquivos em repouso. Gere uma com `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`, armazene-a em um gerenciador de segredos e mantenha backup seguro. Em desenvolvimento, se omitida, a chave é derivada da `SECRET_KEY`; não use esse modo em produção.
- `CORPUSLAB_HOSPITAL_SYNC_TOKEN`: token Bearer para a API de sincronização hospitalar.

Em desenvolvimento, copie `.env.example` para `.env` na raiz do projeto e preencha as configurações SMTP. Para Gmail, use `smtp.gmail.com`, porta `587`, TLS habilitado e uma senha de app do Google (não a senha normal da conta). O arquivo `.env` é carregado na inicialização; variáveis já definidas no ambiente do processo têm prioridade. Reinicie a aplicação após alterar as configurações. Em produção, prefira configurar os valores no gerenciador de segredos da plataforma.

O histórico clínico e as informações de prontuário também são cifrados com Fernet. Mantenha a chave `CORPUSLAB_FILE_ENCRYPTION_KEY` estável e com backup protegido: sem a chave usada para cifrar os dados, eles não podem ser recuperados. Profissionais com atribuição ativa podem consultar e atualizar dados clínicos; cada consulta e atualização é auditada. Contas administrativas são restritas ao suporte de contas e não podem consultar dados clínicos ou pessoais. O paciente deve registrar o consentimento do TCLE vigente antes de autorizar acesso familiar ou compartilhar exames. O aceite com nome digitado não substitui uma assinatura eletrônica qualificada nem validação jurídica institucional.

## Exames e compartilhamento

Somente profissionais com atribuição ativa ao paciente podem anexar PDF, PNG ou JPEG de até 16 MB e registrar laudos. Pacientes podem consultar os exames disponibilizados para sua própria conta, mas não anexar arquivos. Os arquivos são criptografados com Fernet antes de serem gravados no SQLite; a chave não fica no banco. Downloads são entregues em PDF, convertendo imagens quando necessário. Um novo laudo notifica o paciente e os familiares que ainda têm acesso de visualização ao exame. Listagens aceitam filtros por tipo, data e profissional.

O paciente compartilha cada exame com uma conta de familiar/responsável por nome de usuário ou e-mail, escolhe visualização e download separadamente e pode revogar a autorização. O TCLE vigente é obrigatório antes de compartilhar. Cada concessão registra o consentimento explícito. A família vê apenas exames compartilhados; download depende de permissão própria. Visualizações, downloads, tentativas negadas, laudos e alterações de compartilhamento são auditados. A área administrativa em `/admin` gerencia apenas contas de suporte e não expõe relatórios com dados pessoais.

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
