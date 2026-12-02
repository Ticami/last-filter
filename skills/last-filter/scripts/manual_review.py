#!/usr/bin/env python3
"""Write the "Limits and what to review manually" section of a README, specific to THIS project.

    python manual_review.py [PATH] [--lang en|pt] [--insert README.md]

The static tools are heuristics, so instead of a generic disclaimer this lists the hand tests that matter for what the
project actually does: if it has `/orders/<id>` routes it asks you to swap ids between two accounts, if it has uploads it
lists the files to try, if it has no login at all it says so. With --insert the block is placed between
<!-- last-filter:manual-review:start --> and <!-- last-filter:manual-review:end --> markers in the README
(created at the end of the file if missing), so re-running updates it in place.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import security_scan  # noqa: E402
import supply_chain  # noqa: E402
from common import level, utf8_output  # noqa: E402

START, END = "<!-- last-filter:manual-review:start -->", "<!-- last-filter:manual-review:end -->"

T = {
    "en": {
        "title": "## Limits and what to review manually",
        "intro": "Automated checks (`security_scan`, `supply_chain`, `audit`) are heuristics: they find common mistakes, they do not prove the app is safe. Before exposing this project, test these by hand:",
        "auto": "Automated result: {high} high, {medium} medium, {low} low finding(s) when this section was generated.",
        "id": "**Object access.** Log in with two different accounts and request {ex} using the *other* account's id. It must answer 403/404.",
        "admin": "**Privileged routes.** Logged out and as a normal user, open every administrative address ({ex}). Each one must refuse you on the server, not just hide a button.",
        "noauth": "**No authentication.** This project has no login: do not expose it beyond your own machine/network and do not store real personal data in it until access control exists.",
        "pay": "**Payments.** Try to get an order approved without paying: open the success URL directly, replay a webhook with a wrong signature, send a webhook with a different amount or currency, send the same event twice.",
        "upload": "**Uploads.** Try a `.html`/`.php`/`.exe` file, a very large file, and a filename such as `../../x`. All must be rejected or stored safely.",
        "ssrf": "**Server-side requests.** In every field that makes the server fetch a URL, try `http://127.0.0.1:PORT/`, `http://localhost/` and `http://169.254.169.254/`. They must be refused.",
        "numbers": "**Numbers and races.** Send `0`, negative and huge values in numeric fields (quantity, amount, discount, limits), and fire the same request twice at once on anything that spends or counts something (balance, stock, coupons, quotas), e.g. with `curl` in two terminals.",
        "login": "**Brute force.** Try 20 wrong passwords or codes in a row: you should be slowed down or locked out.",
        "db": "**Injection.** Put `'`, `\"` and `;` in every text field and URL parameter; nothing should error or change behaviour.",
        "live": "**Live site.** After deploying, run `last-filter probe https://your-site --i-own-this` and confirm `/.env`, `/.git`, `/docs` and debug consoles are not reachable.",
        "deps": "**Dependencies.** Run `last-filter supply-chain . --osv` (sends package names and versions to OSV.dev) or `pip-audit` / `npm audit` regularly.",
        "notcov": "Not covered by these tools: your business rules, third-party service configuration (database dashboards, payment provider, cloud permissions), and anything that only appears at run time with real data.",
    },
    "pt": {
        "title": "## Limites e o que revisar manualmente",
        "intro": "As verificações automáticas (`security_scan`, `supply_chain`, `audit`) são heurísticas: acham erros comuns, mas não provam que o app é seguro. Antes de expor este projeto, teste na mão:",
        "auto": "Resultado automático: {high} alto(s), {medium} médio(s), {low} baixo(s) quando esta seção foi gerada.",
        "id": "**Acesso a objetos.** Entre com duas contas diferentes e peça {ex} usando o id da *outra* conta. A resposta deve ser 403/404.",
        "admin": "**Rotas privilegiadas.** Sem login e como usuário comum, abra todos os endereços administrativos ({ex}). Cada um deve recusar no servidor, e não só esconder um botão.",
        "noauth": "**Sem autenticação.** Este projeto não tem login: não exponha além da sua máquina/rede e não guarde dados pessoais reais enquanto não houver controle de acesso.",
        "pay": "**Pagamentos.** Tente aprovar um pedido sem pagar: abra a URL de sucesso direto, reenvie um webhook com assinatura errada, envie um webhook com outro valor ou moeda, envie o mesmo evento duas vezes.",
        "upload": "**Uploads.** Tente um arquivo `.html`/`.php`/`.exe`, um arquivo muito grande e um nome como `../../x`. Todos devem ser recusados ou guardados com segurança.",
        "ssrf": "**Requisições feitas pelo servidor.** Em todo campo que faz o servidor buscar uma URL, tente `http://127.0.0.1:PORTA/`, `http://localhost/` e `http://169.254.169.254/`. Devem ser recusadas.",
        "numbers": "**Números e corridas.** Envie `0`, valores negativos e enormes em campos numéricos (quantidade, valor, desconto, limites), e dispare a mesma requisição duas vezes ao mesmo tempo em tudo o que gasta ou conta algo (saldo, estoque, cupons, cotas), por exemplo com `curl` em dois terminais.",
        "login": "**Força bruta.** Tente 20 senhas ou códigos errados seguidos: você deve ser freado ou bloqueado.",
        "db": "**Injeção.** Coloque `'`, `\"` e `;` em todo campo de texto e parâmetro de URL; nada deve dar erro nem mudar o comportamento.",
        "live": "**Site no ar.** Depois de publicar, rode `last-filter probe https://seu-site --i-own-this` e confirme que `/.env`, `/.git`, `/docs` e consoles de debug não respondem.",
        "deps": "**Dependências.** Rode `last-filter supply-chain . --osv` (envia nomes e versões dos pacotes ao OSV.dev) ou `pip-audit` / `npm audit` com frequência.",
        "notcov": "Fora do alcance destas ferramentas: suas regras de negócio, configuração de serviços de terceiros (painel do banco, provedor de pagamento, permissões na nuvem) e tudo o que só aparece em execução com dados reais.",
    },
}


def build(root: Path, lang: str = "en") -> str:
    t = T[lang]
    findings, feats = security_scan.scan_with_features(root)
    sc = supply_chain.scan(root)
    counts = {lv: sum(level(f.severity) == lv for f in findings + sc) for lv in ("high", "medium", "low")}
    bullets = []
    if feats.id_routes:
        ex = ", ".join(f"`{r}`" for r in feats.id_routes[:3])
        bullets.append(t["id"].format(ex=ex))
    if feats.admin_routes:
        bullets.append(t["admin"].format(ex=", ".join(f"`{r}`" for r in sorted(set(feats.admin_routes))[:4])))
    if feats.no_auth:
        bullets.append(t["noauth"])
    if feats.payments:
        bullets.append(t["pay"])
    if feats.upload:
        bullets.append(t["upload"])
    if feats.external_requests:
        bullets.append(t["ssrf"])
    if feats.mutating_routes:
        bullets.append(t["numbers"])
    if feats.login:
        bullets.append(t["login"])
    if feats.database:
        bullets.append(t["db"])
    bullets.append(t["live"])
    bullets.append(t["deps"])
    body = "\n".join(f"- {b}" for b in bullets)
    return f"{START}\n{t['title']}\n\n{t['intro']}\n\n{body}\n\n{t['auto'].format(**counts)}\n\n{t['notcov']}\n{END}\n"


def insert(readme: Path, block: str) -> None:
    text = readme.read_text(encoding="utf-8")
    if START in text and END in text:
        a, b = text.index(START), text.index(END) + len(END)
        text = text[:a] + block.rstrip("\n") + text[b:]
    else:  # place it before the license section when there is one, otherwise at the end
        m = re.search(r"(?m)^## (?:License|Licen[çc]a)\b", text)
        if m:
            text = text[:m.start()] + block + "\n" + text[m.start():]
        else:
            text = text.rstrip("\n") + "\n\n" + block
    readme.write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    utf8_output()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--lang", choices=["en", "pt"], default="en")
    ap.add_argument("--insert", type=Path, help="README file to update in place")
    args = ap.parse_args(argv)
    block = build(Path(args.path).resolve(), args.lang)
    if args.insert:
        insert(args.insert, block)
        print(f"  updated {args.insert}")
    else:
        print(block)
    return 0


if __name__ == "__main__":
    sys.exit(main())
