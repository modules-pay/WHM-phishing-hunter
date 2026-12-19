# Changelog

Todas as mudanças relevantes do Phishing Hunter ficam registradas aqui.
O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e as versões seguem o [SemVer](https://semver.org/lang/pt-BR/).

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
