# Phishing Hunter para cPanel & WHM

[![build](https://github.com/modules-pay/WHM-phishing-hunter/actions/workflows/release.yml/badge.svg)](https://github.com/modules-pay/WHM-phishing-hunter/actions/workflows/release.yml)
[![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue.svg)](LICENSE)

Plugin **gratuito e de código aberto** que procura **kits de phishing e webshells** nos sites do servidor e tira do ar o que encontrar, antes que o IP vá parar em lista negra ou que o datacenter bloqueie a porta 25.

> 🇧🇷 Português · [🇺🇸 English](#english) · [🇪🇸 Español](#español)

![Painel](docs/img/dashboard.png)

## Por que usar

Quando um site é invadido, o invasor costuma subir uma **página falsa de banco ou serviço** (Itaú, Caixa, Nubank, Microsoft, Netflix...) que manda as senhas das vítimas para um **bot do Telegram**. Os antivírus de servidor pegam malware conhecido, mas kits novos passam. O Phishing Hunter olha para o **comportamento** do kit:

| Sinal | Exemplo |
|---|---|
| Envia os dados para fora | bot do Telegram, webhook do Discord, `mail()` ou `.txt` com o que veio do `$_POST` |
| Imita uma marca | título "Itaú - Acesso" + campo de senha num site que não é do Itaú |
| Pede dados sensíveis | cartão, CVV, agência, conta, senha do cartão, código SMS |
| Se esconde | antibot, listas de bloqueio de PhishTank, Netcraft, Google Safe Browsing |
| Guarda o resultado | arquivo com várias linhas `senha: ...` |
| Webshell | executa comando vindo da URL, assinaturas WSO, c99, r57, b374k, Alfa |
| Código ofuscado | `eval(base64_decode(...))`, `gzinflate`, `rot13` |
| Porta de entrada | arquivo PHP dentro de `wp-content/uploads` |

Cada sinal vale pontos. **Nenhum sinal sozinho condena um arquivo**: um plugin legítimo que avisa pedidos no Telegram ou a tela de login do WordPress não são apontados. A soma decide: a partir de 30 pontos é **suspeito**, a partir de 60 é **crítico**. Quando a mesma pasta tem a tela falsa **e** o script que envia os dados, a pasta inteira é apontada como **kit de phishing**.

## Recursos

- **Varredura das pastas públicas** de todas as contas (public_html e domínios adicionais), a cada 30 minutos. Só arquivos novos ou alterados são lidos; o resto vem do cache.
- **Detalhe de cada detecção:** os motivos com a pontuação, os trechos exatos encontrados (com o número da linha), o SHA-256, as datas de criação e alteração.
- **Quarentena** de arquivos ou da pasta inteira do kit: sai do ar na hora, fica sem permissões numa pasta do root e pode ser restaurada.
- **Falso positivo:** marque como ignorado; o mesmo conteúdo (SHA-256) não volta a ser apontado.
- **Quarentena automática** opcional para pontuações muito altas.
- **Alertas por e-mail** ao administrador e **aviso opcional ao dono da conta**, com recomendações (trocar senhas, atualizar plugins).
- **Revendas** veem e agem só nas próprias contas.
- Interface em **português, inglês e espanhol**. Sem licença, sem cadastro e sem serviço externo: nada sai do servidor.

| Detecções | Detalhe |
|---|---|
| ![Detecções](docs/img/detections.png) | ![Detalhe](docs/img/detection.png) |

## Segurança

- A varredura **não segue links simbólicos**, não atravessa outras partições e lê os arquivos com `O_NOFOLLOW`.
- O conteúdo dos arquivos **nunca é executado nem aberto no navegador**: o painel mostra só trechos curtos, escapados.
- A quarentena entra em cada pasta do caminho conferindo dispositivo e inode, então um link trocado no meio do caminho não leva a operação para fora da home. A pasta pública inteira (`public_html`) nunca vai para a quarentena.

## Requisitos

- cPanel & WHM 110 ou mais novo
- AlmaLinux, Rocky Linux, CloudLinux ou CentOS 7
- Acesso root por SSH

## Instalação

Como root, no SSH:

```bash
cd /usr/src
rm -rf phishing-hunter phishing-hunter.tgz
wget https://github.com/modules-pay/WHM-phishing-hunter/releases/latest/download/phishing-hunter.tgz
tar -xzf phishing-hunter.tgz
cd phishing-hunter
sh install.sh
```

Depois abra **WHM → Plugins → Phishing Hunter**. A primeira varredura começa logo após a instalação e lê todos os arquivos dos sites, com prioridade baixa de CPU e de disco.

## Atualização

```bash
phishinghunter update
```

## Desinstalação

```bash
sh /usr/local/phishinghunter/uninstall.sh           # mantém o banco e a quarentena
sh /usr/local/phishinghunter/uninstall.sh --purge   # apaga também o banco e a quarentena
```

## Comando `phishinghunter`

| Comando | O que faz |
|---|---|
| `phishinghunter status` | Situação do serviço e detecções abertas |
| `phishinghunter start` / `stop` / `restart` | Controla o serviço |
| `phishinghunter scan [CONTA]` | Varre agora (só o que é novo ou mudou) |
| `phishinghunter rescan [CONTA]` | Relê todos os arquivos |
| `phishinghunter list [critical]` | Detecções abertas |
| `phishinghunter check ARQUIVO` | Analisa um arquivo e explica a pontuação |
| `phishinghunter quarantine` | Itens na quarentena |
| `phishinghunter quarantine-add ID` | Move uma detecção para a quarentena |
| `phishinghunter restore ID` / `purge ID` | Restaura ou apaga um item da quarentena |
| `phishinghunter logs` | Últimas linhas do log |
| `phishinghunter update` | Instala a versão mais nova do GitHub |

### Arquivos instalados

| Caminho | Conteúdo |
|---|---|
| `/usr/local/phishinghunter/` | Aplicação (Perl), traduções, CSS/JS e o comando |
| `/var/cpanel/phishinghunter/data.db` | Banco SQLite (0600) |
| `/home/.phishinghunter-quarantine/` | Quarentena (uma por partição de contas, root 0700) |
| `/etc/systemd/system/phishinghunter.service` | Serviço |
| `/var/log/phishinghunter.log` | Log (rodado pelo logrotate) |
| `/usr/local/cpanel/whostmgr/docroot/cgi/phishinghunter/` | Tela do WHM |

## Dicas

- **Falso positivo num plugin legítimo:** abra a detecção e clique em *Falso positivo (ignorar)*. Para ignorar uma pasta inteira, use *Configurações → Caminhos ignorados*.
- **Marcas regionais:** inclua em *Configurações → Marcas extras* (cooperativas, lojas e órgãos locais).
- Use junto com o **[Mail Insight](https://github.com/modules-pay/WHM-mail-insight)**: kits que mandam senhas por e-mail aparecem nos dois.

## Contribuindo

Relatos de falsos positivos e de kits que passaram são muito bem-vindos nas [Issues](https://github.com/modules-pay/WHM-phishing-hunter/issues). **Não envie o kit em si**: descreva os sinais (nomes de arquivos, para onde os dados são enviados, título da página).

## Licença

[MIT](LICENSE) © Modules Pay

---

## English

**Phishing Hunter** is a free, open-source plugin for **cPanel & WHM** that finds **phishing kits and webshells** on the server's websites and takes them offline before the IP gets blacklisted. It scores behavior instead of relying only on known signatures: data sent to Telegram/Discord/mail, fake login pages imitating a brand, card and banking fields, antibot scripts, files full of captured passwords, obfuscated PHP and PHP inside upload folders. No single signal flags a file; when a folder has both a fake login page and the script that sends the data out, the whole folder is reported as a kit. Items can be quarantined (offline, restorable) or marked as false positives by SHA-256. The admin gets email alerts, and the account owner can be notified. Resellers see only their own accounts. The interface is available in English, Portuguese and Spanish.

```bash
cd /usr/src && rm -rf phishing-hunter phishing-hunter.tgz
wget https://github.com/modules-pay/WHM-phishing-hunter/releases/latest/download/phishing-hunter.tgz
tar -xzf phishing-hunter.tgz && cd phishing-hunter && sh install.sh
```

## Español

**Phishing Hunter** es un plugin gratuito y de código abierto para **cPanel & WHM** que encuentra **kits de phishing y webshells** en los sitios del servidor y los retira de línea antes de que la IP termine en listas negras. Puntúa el comportamiento en lugar de depender solo de firmas conocidas: datos enviados a Telegram/Discord/correo, pantallas de login falsas que imitan una marca, campos de tarjeta y bancarios, scripts antibot, archivos con contraseñas capturadas, PHP ofuscado y PHP dentro de carpetas de subida. Ninguna señal sola marca un archivo; cuando una carpeta tiene la pantalla falsa y el script que envía los datos, toda la carpeta se reporta como kit. Los elementos se pueden poner en cuarentena (fuera de línea, restaurables) o marcar como falso positivo por SHA-256. El administrador recibe alertas por correo y se puede avisar al dueño de la cuenta. Los revendedores ven solo sus cuentas. La interfaz está disponible en español, portugués e inglés.

```bash
cd /usr/src && rm -rf phishing-hunter phishing-hunter.tgz
wget https://github.com/modules-pay/WHM-phishing-hunter/releases/latest/download/phishing-hunter.tgz
tar -xzf phishing-hunter.tgz && cd phishing-hunter && sh install.sh
```
