# ✨ repo-polish — deixe seu projeto no GitHub profissional *e* seguro para publicar

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Tests](https://github.com/Ticami/repo-polish/actions/workflows/tests.yml/badge.svg)
![License](https://img.shields.io/badge/licen%C3%A7a-MIT-green)
![Claude Code](https://img.shields.io/badge/Claude%20Code-skill-D97757)

[English](README.md) · **Português**

Uma *skill* do [Claude Code](https://claude.com/claude-code), com scripts em Python que funcionam sozinhos (sem IA), para preparar um projeto para o portfólio:

1. **Auditoria** do repositório: segredos vazados (inclusive no histórico do git), arquivos que não deveriam estar lá e itens básicos faltando.
2. **Revisão de segurança**: rota `/admin` sem login, **preço** ou **"pagamento aprovado"** vindos do navegador, CORS aberto, chaves fracas…
3. **Teste do app rodando**: portas que deveriam estar fechadas (`/admin`, `/.env`, `/.git`, `/api/users`, console de debug).
4. **Capturas de tela e GIFs reais** do app com Chrome headless.
5. **README pronto**: selos, demonstração, como rodar e limitações honestas.

Nasceu depois de ajustar oito projetos reais à mão: a primeira coisa que ele teria achado foi um token de bot do Telegram escrito no código de um repositório público.

## Veja funcionando

O repositório traz uma loja de exemplo **propositalmente insegura** ([`examples/vulnerable_shop`](examples/vulnerable_shop/app.py)) e a versão corrigida ([`examples/fixed_shop`](examples/fixed_shop/app.py)).

**Revisão do código**: quatro erros na loja vulnerável, nenhum depois da correção:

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
| Erros clássicos | `debug=True`, SQL concatenado, JWT sem verificação, CORS `*` com credenciais, senha em MD5, login sem limite de tentativas | [checklist](skills/repo-polish/references/security-checklist.md) |
| Arquivos expostos no site no ar | `/.env`, `/.git/config`, backups, `/docs`, `/metrics`, cabeçalhos de segurança ausentes | `probe.py` |

São heurísticas: encontram os buracos comuns de forma barata, mas **não provam** que o app é seguro. O [checklist](skills/repo-polish/references/security-checklist.md) lista também o que testar na mão (entrar como usuário comum e tentar todas as URLs de admin; trocar o id em `/orders/7`).

## Instalação

### Como skill do Claude Code
```bash
git clone https://github.com/Ticami/repo-polish.git
cp -r repo-polish/skills/repo-polish ~/.claude/skills/        # todos os projetos
# ou: cp -r repo-polish/skills/repo-polish SEU_PROJETO/.claude/skills/   # só um projeto
```
Depois peça ao Claude: *"deixe este repositório pronto para o portfólio"* ou *"verifique a segurança do meu projeto"*.

### Só os scripts (sem IA)
```bash
pip install selenium pillow          # só para o capture.py
python skills/repo-polish/scripts/audit.py . --history
python skills/repo-polish/scripts/security_scan.py .
python skills/repo-polish/scripts/probe.py http://127.0.0.1:5000
python skills/repo-polish/scripts/capture.py capture.json
python skills/repo-polish/scripts/terminal_gif.py transcricao.txt -o docs/demo.gif
python skills/repo-polish/scripts/badges.py .
```
Códigos de saída: `0` limpo · `1` avisos · `2` erros, então servem também no CI.

## Os scripts

| Script | O que faz |
|---|---|
| `audit.py` | Segredos (árvore de arquivos e, com `--history`, todos os commits), arquivos indevidos, arquivos grandes, falta de README/LICENSE/.gitignore |
| `security_scan.py` | Revisão estática de segurança em Python/JS/SQL/configuração |
| `probe.py` | Cerca de 30 requisições GET comuns num app rodando: caminhos sensíveis, cabeçalhos, cookies, CORS. **Só endereços locais/privados**, a menos que use `--i-own-this` |
| `capture.py` | Sobe o app, percorre um fluxo, salva PNGs e um GIF ([referência da configuração](skills/repo-polish/references/capture-config.md)) |
| `terminal_gif.py` | Anima uma sessão de terminal gravada, para CLIs e jogos (nunca inventa saída) |
| `badges.py` | Detecta a stack e imprime selos do shields.io |

Só biblioteca padrão, exceto `capture.py` e `terminal_gif.py` (Pillow, Selenium). Os READMEs partem dos [modelos](skills/repo-polish/templates).

## Uso responsável
O `probe.py` faz requisições de leitura comuns e recusa endereços fora da sua rede por padrão. Use só em sistemas seus ou com autorização por escrito.

## Testes
```bash
pip install -r requirements-dev.txt
python -m pytest -q tests
```
19 testes, incluindo um teste de ponta a ponta do `capture.py` com navegador real (ignorado se não houver Chrome) e um servidor HTTP local para o `probe.py`.

## Próximos passos
- Mais linguagens no `security_scan` (Go, PHP, Java/Spring)
- GitHub Action que roda a auditoria em cada pull request
- Modo `--fix` para os casos seguros (`.gitignore`, `git rm --cached`)

## Licença
MIT — veja [LICENSE](LICENSE). Contribuições são bem-vindas: abra uma issue com o padrão vulnerável que você quer ver detectado.
