# Changelog

Todas as mudanças relevantes do Phishing Hunter ficam registradas aqui.
O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e as versões seguem o [SemVer](https://semver.org/lang/pt-BR/).

## [1.0.1] - 2026-12-19

### Corrigido
Regras revistas com os resultados da primeira varredura em um servidor real (menos falsos positivos):
- **PHP em uploads:** só vale para pastas `uploads` de envio de arquivos (não para pastas de código chamadas "upload" no Joomla, Kirki, UpdraftPlus, Akeeba) e ignora arquivos-guarda como `index.php` vazio ou "silence is golden".
- **Webshell:** os nomes de webshells conhecidos não contam em listas de assinaturas de plugins de segurança (CleanTalk, Wordfence, Sucuri...); passa a pegar `eval(...$_POST...)` mesmo com `base64_decode`/`substr` no meio.
- **Senha enviada por e-mail:** só conta quando o destinatário é um endereço fixo de fora da conta (como fazem os kits), não o e-mail do próprio usuário em sistemas de cadastro.
- **Arquivo com senhas capturadas:** só linhas curtas no formato `senha: valor`, não código-fonte com `$password = ...`.
- **Nome típico de kit:** `telegram.php`, `bot.php` e `token.php` deixam de contar (nomes comuns em integrações legítimas).
- **Pasta de kit:** exige tela de login convincente (marca, cartão ou banco) ou envio forte dos dados (Telegram, Discord, arquivo de resultados).
- Campos de cartão sozinhos pesam menos (telas de pagamento legítimas).
- Na atualização, todos os arquivos são relidos uma vez com as regras novas; o que deixar de ser suspeito sai da lista de abertas.

## [1.0.0] - 2026-12-19

### Adicionado
- Primeira versão.
- Varredura incremental das pastas públicas de todas as contas (só arquivos novos ou alterados são lidos).
- Detecção por pontuação: envio de dados para Telegram, Discord, e-mail ou arquivo; captura de senha/cartão; telas de login que imitam marcas (bancos, governo e serviços do Brasil e internacionais); campos de cartão e bancários; antibot e listas de bloqueio; arquivos com senhas capturadas; webshells; PHP ofuscado; PHP em pastas de upload.
- Detecção de pastas de kit (tela falsa + envio dos dados na mesma pasta).
- Detalhe de cada detecção com motivos, pontos, trechos e SHA-256.
- Quarentena de arquivos e pastas (fora do ar, sem permissões, restaurável), falso positivo por SHA-256 e quarentena automática opcional.
- Alertas por e-mail ao administrador e aviso opcional ao dono da conta.
- Revendas veem só as próprias contas.
- Interface em português, inglês e espanhol.
- Instalação pelo SSH, serviço systemd com prioridade baixa e comando `phishinghunter`.
