🇺🇸 **[Read in English](README.md)** · 🇧🇷 Português

# ✨ last-filter — deixe seu projeto no GitHub profissional *e* seguro para publicar

> **O último filtro antes de publicar.**

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Tests](https://github.com/Ticami/last-filter/actions/workflows/tests.yml/badge.svg)
![License](https://img.shields.io/badge/licen%C3%A7a-MIT-green)
![Claude Code](https://img.shields.io/badge/Claude%20Code-skill-D97757)

Uma *skill* do [Claude Code](https://claude.com/claude-code), com scripts em Python que funcionam sozinhos (sem IA), para preparar um projeto para o portfólio:

1. **Auditoria** do repositório: segredos vazados (inclusive no histórico do git), arquivos que não deveriam estar lá e itens básicos faltando.
2. **Revisão de segurança**: rota `/admin` sem login, **preço** ou **"pagamento aprovado"** vindos do navegador, CORS aberto, chaves fracas…
3. **Cadeia de suprimentos e CI/CD**: lockfiles, GitHub Actions sem versão fixa, workflows arriscados, erros em Dockerfile/compose e consulta opcional de vulnerabilidades conhecidas (OSV.dev).
4. **Teste do app rodando**: portas que deveriam estar fechadas (`/admin`, `/.env`, `/.git`, `/api/users`, console de debug).
5. **Capturas de tela e GIFs reais** do app com Chrome headless.
6. **README pronto**: selos, demonstração, como rodar e uma seção "o que revisar manualmente" **específica do projeto**.
7. **Manutenção do repositório**: formulários de issue, modelo de PR, CONTRIBUTING/SECURITY/CHANGELOG, labels consistentes, descrição/tópicos/site e uma lista somente-leitura de PRs de bots e branches velhos para limpar.

Nasceu depois de ajustar oito projetos reais à mão: a primeira coisa que ele teria achado foi um token de bot do Telegram escrito no código de um repositório público.

## Veja funcionando

O repositório traz uma loja de exemplo **propositalmente insegura** ([`examples/vulnerable_shop`](examples/vulnerable_shop/app.py)) e a versão corrigida ([`examples/fixed_shop`](examples/fixed_shop/app.py)).

**Revisão do código**: seis achados de severidade alta (e nove médios) na loja vulnerável, nenhum depois da correção:

![security_scan](docs/scan.gif)

**Teste do app rodando**: a mesma loja entrega `/.env`, o console de debug do Werkzeug e `/admin` para qualquer pessoa:

![probe](docs/probe.gif)

**Capturas e GIF gerados a partir de um arquivo de configuração** (aqui, o app Sabor Express):

![capture](docs/example-sabor-express/demo.gif)

## O que ele pega

| Problema | Como aparece | Verificação |
|---|---|---|
| Digitar `/admin` abre o painel | Rota administrativa sem checagem de login/perfil | `admin-no-auth`, `probe` |
| Preço, desconto, perfil ou `is_admin` vêm do corpo da requisição | `request.json["price"]`, `req.body.total`, `User(**request.json)` | `client-trusted-value`, `mass-assignment` |
| Compra "aprovada por trás" | `/payment/success` marca o pedido como pago; webhook sem verificar assinatura | `payment-from-url`, `webhook-unsigned` |
| Segredos vazados | Tokens no código **ou em commits antigos**, `.env` versionado, `VITE_…SECRET` | `audit.py --history`, `secret-in-frontend` |
| Regras de banco abertas | Firebase `if true`, tabelas Supabase sem RLS | `firebase-open`, `rls-missing` |
| App sem login nenhum | Rotas que leem/alteram dados (ou app Streamlit com banco) e nenhuma autenticação no projeto | `no-auth-app` |
| Dados de outra pessoa | `GET /orders/<id>` carrega o registro sem checar se pertence a quem pediu (IDOR) | `idor-no-owner-check` |
| Lógica de dinheiro | Valores negativos/zero, ler e depois gravar saldo/estoque/cupom (corrida), valor do webhook não conferido | `amount-not-validated`, `race-condition`, `webhook-no-amount-check` |
| Abuso de endpoints públicos | Sem limite de tentativas em login/reset/OTP/webhook, upload inseguro, path traversal, SSRF, JWT sem expiração | `no-rate-limit`, `upload-*`, `path-traversal`, `ssrf`, `jwt-*` |
| CI/CD e contêineres | Actions sem SHA, `write-all`, `pull_request_target`, injeção de script, contêiner como root, segredo em `ENV`, socket do Docker | `supply_chain.py` |
| Erros clássicos | `debug=True`, SQL concatenado, JWT sem verificação, CORS `*` com credenciais, senha em MD5, login sem limite de tentativas | [checklist](skills/last-filter/references/security-checklist.md) |
| Arquivos expostos no site no ar | `/.env`, `/.git/config`, backups, `/docs`, `/metrics`, cabeçalhos de segurança ausentes | `supply_chain.py` | Lockfiles, requirements fixados, GitHub Actions (SHA, `permissions`, `pull_request_target`, injeção de script), higiene de Dockerfile e compose; `--osv` para vulnerabilidades conhecidas |
| `manual_review.py` | Gera a seção "Limites e o que revisar manualmente" do README, específica do projeto e atualizada no lugar entre marcadores |
| `readme_check.py` | Verifica o próprio README: links/imagens locais quebrados, imagens sem texto alternativo, exemplos Python/JSON que não compilam, falta de seção de uso; `--online` para links e selos mortos, `--doctest` para rodar exemplos `>>>` |
| `community.py` | Cria o que falta de formulários de issue, modelo de PR, CONTRIBUTING, SECURITY, CHANGELOG e guia de labels (inglês ou português), sem sobrescrever |
| `github_meta.py` | `propose` descrição/tópicos/site, `labels` (só cria as que faltam com `--apply`), `stale` PRs de bots e branches velhos. Imprime comandos; não altera nada sozinho |
| `probe.py` |

São heurísticas: encontram os buracos comuns de forma barata, mas **não provam** que o app é seguro. O [checklist](skills/last-filter/references/security-checklist.md) lista também o que testar na mão (entrar como usuário comum e tentar todas as URLs de admin; trocar o id em `/orders/7`).

## Instalação

### Como skill do Claude Code
```bash
git clone https://github.com/Ticami/last-filter.git
cp -r last-filter/skills/last-filter ~/.claude/skills/        # todos os projetos
# ou: cp -r last-filter/skills/last-filter SEU_PROJETO/.claude/skills/   # só um projeto
```
Depois peça ao Claude: *"deixe este repositório pronto para o portfólio"* ou *"verifique a segurança do meu projeto"*.

### Como linha de comando
```bash
pip install git+https://github.com/Ticami/last-filter.git
last-filter check .                 # auditoria + segurança + cadeia de suprimentos + README, um resumo só
last-filter audit . --history       # segredos em arquivos e no histórico do git
last-filter scan . --fail-on high   # revisão estática; só achados altos falham (CI)
last-filter probe http://127.0.0.1:5000
last-filter manual-review . --lang pt --insert README.md
last-filter --help                  # todos os comandos
```
Para capturas e GIFs instale os extras: `pip install "last-filter[capture] @ git+https://github.com/Ticami/last-filter.git"`.
Cada `last-filter <comando>` é exatamente o script de mesma função abaixo, então a CLI e a skill se comportam igual.

### Ou rode os scripts direto (sem instalar)
```bash
pip install selenium pillow          # só para o capture.py
python skills/last-filter/scripts/audit.py . --history
python skills/last-filter/scripts/security_scan.py .
python skills/last-filter/scripts/supply_chain.py .            # --osv consulta CVEs conhecidos (envia nomes/versões dos pacotes)
python skills/last-filter/scripts/probe.py http://127.0.0.1:5000
python skills/last-filter/scripts/capture.py capture.json
python skills/last-filter/scripts/terminal_gif.py transcricao.txt -o docs/demo.gif
python skills/last-filter/scripts/badges.py .
python skills/last-filter/scripts/manual_review.py . --lang pt --insert README.pt-BR.md
python skills/last-filter/scripts/readme_check.py README.md        # --online confere todos os links e selos
python skills/last-filter/scripts/community.py . --write --lang pt # formulários de issue, modelo de PR, CONTRIBUTING, SECURITY, CHANGELOG
python skills/last-filter/scripts/github_meta.py stale --repo DONO/REPO
```
Os achados são **alto / médio / baixo**. Códigos de saída: `0` limpo · `1` avisos · `2` alto. No CI use `--fail-on high` para só falhar com achados altos (`--fail-on never` enquanto só está polindo o README).

## Os scripts

| Script | O que faz |
|---|---|
| `audit.py` | Segredos (árvore de arquivos e, com `--history`, todos os commits), arquivos indevidos, arquivos grandes, falta de README/LICENSE/.gitignore |
| `security_scan.py` | Revisão estática de segurança em Python/JS/SQL/configuração |
| `probe.py` | Cerca de 30 requisições GET comuns num app rodando: caminhos sensíveis, cabeçalhos, cookies, CORS. **Só endereços locais/privados**, a menos que use `--i-own-this` |
| `capture.py` | Sobe o app, percorre um fluxo, salva PNGs e um GIF ([referência da configuração](skills/last-filter/references/capture-config.md)) |
| `terminal_gif.py` | Anima uma sessão de terminal gravada, para CLIs e jogos (nunca inventa saída) |
| `badges.py` | Detecta a stack e imprime selos do shields.io |

Só biblioteca padrão, exceto `capture.py` e `terminal_gif.py` (Pillow, Selenium). Os READMEs partem dos [modelos](skills/last-filter/templates).

## Uso responsável
O `probe.py` faz requisições de leitura comuns e recusa endereços fora da sua rede por padrão. Use só em sistemas seus ou com autorização por escrito.

## Testes
```bash
pip install -r requirements-dev.txt
python -m pytest -q tests
```
70 testes, incluindo um teste de ponta a ponta do `capture.py` com navegador real (ignorado se não houver Chrome) e um servidor HTTP local para o `probe.py`.

## Próximos passos
- Mais linguagens no `security_scan` (Go, PHP, Java/Spring)
- GitHub Action reutilizável com `audit` e `supply_chain`
- Modo `--fix` para os casos seguros (`.gitignore`, `git rm --cached`, bloco `permissions:`)

<!-- last-filter:manual-review:start -->
## Limites e o que revisar manualmente

As verificações automáticas (`security_scan`, `supply_chain`, `audit`) são heurísticas: acham erros comuns, mas não provam que o app é seguro. Antes de expor este projeto, teste na mão:

- **Requisições feitas pelo servidor.** Em todo campo que faz o servidor buscar uma URL, tente `http://127.0.0.1:PORTA/`, `http://localhost/` e `http://169.254.169.254/`. Devem ser recusadas.
- **Injeção.** Coloque `'`, `"` e `;` em todo campo de texto e parâmetro de URL; nada deve dar erro nem mudar o comportamento.
- **Site no ar.** Depois de publicar, rode `python probe.py https://seu-site --i-own-this` e confirme que `/.env`, `/.git`, `/docs` e consoles de debug não respondem.
- **Dependências.** Rode `python supply_chain.py . --osv` (envia nomes e versões dos pacotes ao OSV.dev) ou `pip-audit` / `npm audit` com frequência.

Resultado automático: 0 alto(s), 2 médio(s), 3 baixo(s) quando esta seção foi gerada.

Fora do alcance destas ferramentas: suas regras de negócio, configuração de serviços de terceiros (painel do banco, provedor de pagamento, permissões na nuvem) e tudo o que só aparece em execução com dados reais.
<!-- last-filter:manual-review:end -->

## Licença
MIT — veja [LICENSE](LICENSE). Contribuições são bem-vindas: abra uma issue com o padrão vulnerável que você quer ver detectado.
