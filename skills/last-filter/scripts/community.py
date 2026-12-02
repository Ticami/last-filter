#!/usr/bin/env python3
"""Create the "community health" files GitHub looks for: issue forms, PR template, CONTRIBUTING, SECURITY, CHANGELOG, label guide.

    python community.py [PATH] [--lang en|pt] [--write] [--force]

Without --write it only reports what is missing. With --write it creates the missing files (never overwrites an existing
one unless --force), filling in the project name, repository, and the test command it detects (pytest, npm test,
cargo test, go test, mvn test). Review and edit the result: templates are a starting point, not legal or security advice.

Files: .github/ISSUE_TEMPLATE/{bug.yml,feature.yml,config.yml}, .github/PULL_REQUEST_TEMPLATE.md, .github/labels.md,
CONTRIBUTING.md, SECURITY.md, CHANGELOG.md (Keep a Changelog layout).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from common import utf8_output  # noqa: E402

FILES = [
    ".github/ISSUE_TEMPLATE/bug.yml",
    ".github/ISSUE_TEMPLATE/feature.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/labels.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CHANGELOG.md",
]

T: dict[str, dict[str, str]] = {"en": {}, "pt": {}}

T["en"][".github/ISSUE_TEMPLATE/bug.yml"] = """name: Bug report
description: Something does not work as documented.
labels: [bug]
body:
  - type: markdown
    attributes:
      value: |
        Thanks for taking the time. Please search existing issues first.
        Report security problems privately (see SECURITY.md), not here.
        Remove passwords, tokens and personal data from logs and screenshots.
  - type: input
    id: version
    attributes:
      label: Version and environment
      description: Project version or commit, OS, language/runtime version.
    validations:
      required: true
  - type: textarea
    id: reproduction
    attributes:
      label: Steps to reproduce
      description: The smallest set of steps or code that shows the problem.
    validations:
      required: true
  - type: textarea
    id: expected
    attributes:
      label: Expected behavior
    validations:
      required: true
  - type: textarea
    id: actual
    attributes:
      label: Actual behavior
      description: What happened instead, with error messages (secrets removed).
    validations:
      required: true
"""
T["en"][".github/ISSUE_TEMPLATE/feature.yml"] = """name: Feature request
description: Suggest an improvement or a new capability.
labels: [enhancement]
body:
  - type: textarea
    id: problem
    attributes:
      label: Problem
      description: What are you trying to do, and what gets in the way?
    validations:
      required: true
  - type: textarea
    id: proposal
    attributes:
      label: Proposed solution
    validations:
      required: true
  - type: textarea
    id: alternatives
    attributes:
      label: Alternatives considered
"""
T["en"][".github/ISSUE_TEMPLATE/config.yml"] = """blank_issues_enabled: false
contact_links:
  - name: Questions and usage help
    url: https://github.com/{{repo}}#readme
    about: Start with the README; open an issue only for bugs and concrete proposals.
  - name: Security reports
    url: https://github.com/{{repo}}/security/policy
    about: Report vulnerabilities privately, following the security policy.
"""
T["en"][".github/PULL_REQUEST_TEMPLATE.md"] = """## What and why

<!-- Describe the problem and the change. Link the issue with "Closes #123". -->

## How it was tested

- [ ] `{{test_cmd}}`
- [ ] Documentation/README updated when behavior changed
- [ ] `CHANGELOG.md` updated under **Unreleased** for user-visible changes
- [ ] No secrets, tokens or personal data in the diff

<!-- Screenshots or logs help for UI changes. Mention limitations and anything you did not test. -->
"""
T["en"][".github/labels.md"] = """# Label conventions

Use the same labels on issues and pull requests so the project stays easy to triage.
Create them with `python github_meta.py labels --apply` (dry run by default).

**Kind** (pick one): `bug`, `enhancement`, `documentation`, `dependencies`, `question`.

**Area** (add the ones that apply): `area:docs`, `area:testing`, `area:ci`{{areas}}

**Status and triage**: `good first issue` for small, well-defined starter tasks, `help wanted` when outside
contributions are welcome, `breaking-change` for changes that break users, `duplicate`, `invalid` and `wontfix`
only when closing an issue, always with a reason or link.

Avoid inventing new spellings of an existing kind or area.
"""
T["en"]["CONTRIBUTING.md"] = """# Contributing to {{name}}

Thanks for helping! Small, focused pull requests are the easiest to review.

## Getting started
1. Fork the repository and create a branch: `git checkout -b my-change`.
2. Make your change and add or update tests.
3. Run the checks: `{{test_cmd}}`.
4. Update `CHANGELOG.md` (under **Unreleased**) and the README if behavior changed.
5. Open a pull request using the template and describe what and why.

## Reporting bugs and ideas
Use the issue forms. Include the smallest reproduction you can. For security problems, **do not open a public
issue**; follow [SECURITY.md](SECURITY.md).

## Style
Follow the conventions you see in the code. Keep commit messages short and in the imperative ("Fix crash on empty file").

## Conduct
Be kind and constructive. Harassment and personal attacks are not tolerated; maintainers may remove comments or contributions that cross the line.
"""
T["en"]["SECURITY.md"] = """# Security Policy

## Supported versions
Security fixes are applied to the latest release (and the default branch).

## Reporting a vulnerability
Please report security issues **privately** through GitHub:
[Report a vulnerability](https://github.com/{{repo}}/security/advisories/new) (enable *Private vulnerability reporting*
in the repository settings if the link does not work). Do not open public issues for undisclosed vulnerabilities.

Include the steps to reproduce, the impact, and a suggested fix if you have one. You can expect an acknowledgement within a few days.

## Scope
{{One or two sentences: what this project does with untrusted input, files, network and credentials.}}
"""
T["en"]["CHANGELOG.md"] = """# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
-

### Changed
-

### Fixed
-
"""

T["pt"][".github/ISSUE_TEMPLATE/bug.yml"] = """name: Relato de bug
description: Algo não funciona como descrito.
labels: [bug]
body:
  - type: markdown
    attributes:
      value: |
        Obrigado por ajudar. Procure antes se o problema já foi relatado.
        Falhas de segurança devem ser relatadas em particular (veja SECURITY.md), não aqui.
        Remova senhas, tokens e dados pessoais de logs e capturas de tela.
  - type: input
    id: version
    attributes:
      label: Versão e ambiente
      description: Versão ou commit do projeto, sistema operacional e versão da linguagem.
    validations:
      required: true
  - type: textarea
    id: reproduction
    attributes:
      label: Passos para reproduzir
      description: O menor conjunto de passos ou de código que mostra o problema.
    validations:
      required: true
  - type: textarea
    id: expected
    attributes:
      label: Comportamento esperado
    validations:
      required: true
  - type: textarea
    id: actual
    attributes:
      label: Comportamento atual
      description: O que aconteceu, com as mensagens de erro (sem segredos).
    validations:
      required: true
"""
T["pt"][".github/ISSUE_TEMPLATE/feature.yml"] = """name: Sugestão de melhoria
description: Proponha uma melhoria ou um recurso novo.
labels: [enhancement]
body:
  - type: textarea
    id: problem
    attributes:
      label: Problema
      description: O que você quer fazer e o que atrapalha?
    validations:
      required: true
  - type: textarea
    id: proposal
    attributes:
      label: Solução proposta
    validations:
      required: true
  - type: textarea
    id: alternatives
    attributes:
      label: Alternativas consideradas
"""
T["pt"][".github/ISSUE_TEMPLATE/config.yml"] = """blank_issues_enabled: false
contact_links:
  - name: Dúvidas e ajuda de uso
    url: https://github.com/{{repo}}#readme
    about: Comece pelo README; abra uma issue só para bugs e propostas concretas.
  - name: Falhas de segurança
    url: https://github.com/{{repo}}/security/policy
    about: Relate vulnerabilidades em particular, seguindo a política de segurança.
"""
T["pt"][".github/PULL_REQUEST_TEMPLATE.md"] = """## O quê e por quê

<!-- Descreva o problema e a mudança. Vincule a issue com "Closes #123". -->

## Como foi testado

- [ ] `{{test_cmd}}`
- [ ] Documentação/README atualizados quando o comportamento mudou
- [ ] `CHANGELOG.md` atualizado em **Unreleased** para mudanças visíveis ao usuário
- [ ] Nenhum segredo, token ou dado pessoal no diff

<!-- Capturas de tela ou logs ajudam em mudanças de interface. Cite limitações e o que não foi testado. -->
"""
T["pt"][".github/labels.md"] = """# Convenção de labels

Use as mesmas labels em issues e pull requests para facilitar a triagem.
Crie-as com `python github_meta.py labels --apply` (por padrão só mostra o plano).

**Tipo** (escolha um): `bug`, `enhancement`, `documentation`, `dependencies`, `question`.

**Área** (as que se aplicarem): `area:docs`, `area:testing`, `area:ci`{{areas}}

**Status e triagem**: `good first issue` para tarefas pequenas e bem definidas, `help wanted` quando contribuições
externas são bem-vindas, `breaking-change` para mudanças que quebram usuários, `duplicate`, `invalid` e `wontfix`
só ao fechar uma issue, sempre com motivo ou link.

Evite criar novas grafias para um tipo ou área que já existe.
"""
T["pt"]["CONTRIBUTING.md"] = """# Contribuindo com {{name}}

Obrigado por ajudar! Pull requests pequenos e focados são os mais fáceis de revisar.

## Primeiros passos
1. Faça um fork e crie uma branch: `git checkout -b minha-mudanca`.
2. Faça a mudança e adicione ou atualize os testes.
3. Rode as verificações: `{{test_cmd}}`.
4. Atualize o `CHANGELOG.md` (em **Unreleased**) e o README se o comportamento mudou.
5. Abra um pull request com o modelo e descreva o quê e por quê.

## Relatando bugs e ideias
Use os formulários de issue e inclua a menor reprodução possível. Para falhas de segurança, **não abra uma issue
pública**; siga o [SECURITY.md](SECURITY.md).

## Estilo
Siga as convenções que já existem no código. Mensagens de commit curtas, no imperativo ("Corrige falha com arquivo vazio").

## Conduta
Seja gentil e construtivo. Assédio e ataques pessoais não são tolerados; mantenedores podem remover comentários ou contribuições que passem do limite.
"""
T["pt"]["SECURITY.md"] = """# Política de Segurança

## Versões com suporte
Correções de segurança são aplicadas na versão mais recente (e na branch principal).

## Como relatar uma vulnerabilidade
Relate **em particular** pelo GitHub:
[Relatar uma vulnerabilidade](https://github.com/{{repo}}/security/advisories/new) (ative o *Private vulnerability
reporting* nas configurações do repositório se o link não funcionar). Não abra issues públicas para vulnerabilidades ainda não divulgadas.

Inclua os passos para reproduzir, o impacto e, se tiver, uma sugestão de correção. Você pode esperar uma resposta em alguns dias.

## Escopo
{{Uma ou duas frases: o que este projeto faz com entradas não confiáveis, arquivos, rede e credenciais.}}
"""
T["pt"]["CHANGELOG.md"] = """# Changelog

Todas as mudanças relevantes deste projeto são registradas aqui. O formato segue o
[Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o projeto usa
[Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [Unreleased]

### Adicionado
-

### Alterado
-

### Corrigido
-
"""


def detect_repo(root: Path) -> str:
    r = subprocess.run(["git", "-C", str(root), "remote", "get-url", "origin"], capture_output=True, text=True)
    m = re.search(r"github\.com[:/]([^/\s]+/[^/\s]+?)(?:\.git)?\s*$", r.stdout.strip())
    return m.group(1) if m else "OWNER/REPO"


def detect_test_cmd(root: Path) -> str:
    has = lambda *n: any((root / x).exists() for x in n)  # noqa: E731
    if has("pytest.ini", "tox.ini") or any(root.glob("tests/test_*.py")) or any(root.glob("*/tests/test_*.py")):
        return "python -m pytest"
    if has("package.json"):
        return "npm test"
    if has("Cargo.toml"):
        return "cargo test"
    if has("go.mod"):
        return "go test ./..."
    if has("pom.xml"):
        return "mvn test"
    return "run the tests (add the command here)"


def detect_areas(root: Path) -> str:
    skip = {".git", ".github", "docs", "tests", "test", "node_modules", "venv", ".venv", "dist", "build", "__pycache__", "examples", "scripts"}
    names = sorted(d.name for d in root.iterdir() if d.is_dir() and not d.name.startswith(".") and d.name.lower() not in skip)[:6]
    return "".join(f", `area:{n.lower()}`" for n in names)


def plan(root: Path, lang: str = "en") -> list[tuple[str, bool]]:
    return [(f, (root / f).exists()) for f in FILES]


def render(text: str, ctx: dict[str, str]) -> str:
    for k, v in ctx.items():
        text = text.replace("{{" + k + "}}", v)
    return text


def write_missing(root: Path, lang: str = "en", force: bool = False) -> list[str]:
    ctx = {"name": root.name, "repo": detect_repo(root), "test_cmd": detect_test_cmd(root), "areas": detect_areas(root)}
    written = []
    for rel, exists in plan(root, lang):
        if exists and not force:
            continue
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render(T[lang][rel], ctx), encoding="utf-8")
        written.append(rel)
    return written


def main(argv: list[str] | None = None) -> int:
    utf8_output()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--lang", choices=["en", "pt"], default="en")
    ap.add_argument("--write", action="store_true", help="create the missing files")
    ap.add_argument("--force", action="store_true", help="overwrite existing files (with --write)")
    args = ap.parse_args(argv)
    root = Path(args.path).resolve()
    if args.write:
        written = write_missing(root, args.lang, args.force)
        for w in written:
            print(f"  wrote {w}")
        print(f"{len(written)} file(s) written. Review and edit them (security contact, scope, test command).")
        return 0
    missing = [f for f, exists in plan(root) if not exists]
    for f, exists in plan(root):
        print(f"  {'ok     ' if exists else 'missing'} {f}")
    print(f"\n{len(missing)} missing. Run with --write to create them.")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
