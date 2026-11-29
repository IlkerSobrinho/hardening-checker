<div align="center">

# 🔒 Hardening Checker

**Auditoria de hardening para servidores Linux inspirada em CIS Benchmarks** — escrito em **Python puro**, sem dependências externas e estritamente *read-only* (não altera o sistema).

<p>
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/Linux-CIS_Benchmarks-FCC624?style=for-the-badge&logo=linux&logoColor=black" alt="Linux CIS Benchmarks"/>
  <img src="https://img.shields.io/badge/Zero_Dependencies-stdlib-22c55e?style=for-the-badge" alt="Zero Dependencies"/>
  <img src="https://img.shields.io/badge/pytest-Testes-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white" alt="pytest"/>
  <img src="https://img.shields.io/badge/Vibe_Coded-Google_Antigravity_%7C_Gemini-8E75FF?style=for-the-badge&logo=googlegemini&logoColor=white" alt="Vibe Coded com Google Antigravity e Gemini"/>
</p>

</div>

---

## 🤖 Desenvolvimento Assistido por IA (Vibe Coding)

Este projeto foi construído utilizando **Vibe Coding / AI-Assisted Engineering** no modelo **Human-in-the-Loop**:

- **Ferramenta / IA utilizada:** **Google Antigravity** (com modelos **Gemini**).
- **Papel humano (direção & segurança):** definição dos controles de hardening inspirados em CIS Benchmarks (SSH, contas, permissões críticas, kernel/sysctl e firewall), decisão arquitetural por modo estritamente *read-only* com `--root` configurável e sem dependências externas, revisão técnica e validação via fixtures e `pytest`.
- **Papel da IA:** aceleração na implementação dos verificadores, cálculo de pontuação ponderada por severidade (0–100), CLI com suporte a CI (`--json` e `--fail-under`) e geração da suíte de testes.

---

## 🛠️ Linguagens & Stack Tecnológica

| Camada | Tecnologias |
|---|---|
| **Linguagem principal** | **Python 3** (100% biblioteca padrão em runtime — ideal para rodar direto em servidores Linux sem instalar pacotes) |
| **Domínio & Padrões** | **Linux Hardening**, controles inspirados em **CIS Benchmarks**, `sshd_config` / `sshd_config.d`, `sysctl` |
| **Automação & CI/CD** | Saída em **Texto** e **JSON**, flag `--fail-under` com exit code `1` para gates de segurança em pipelines |
| **Qualidade & Testes** | `pytest` + ambiente simulado vulnerável em `samples/` |

---

## 🔍 Verificações

| Área | Exemplos |
|---|---|
| **SSH** | `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`, timeout ocioso (suporta `sshd_config.d`) |
| **Arquivos** | permissões de `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `sshd_config` |
| **Contas** | UID 0 duplicado (backdoor), senhas vazias |
| **Kernel / Rede** | `ip_forward`, SYN cookies, redirects ICMP, `rp_filter`, ASLR |
| **Serviços** | firewall instalado, atualizações automáticas |

Cada falha exibe o comando de correção sugerido. A nota final (**0–100**) é ponderada pela severidade de cada achado.

## 🚀 Como usar

```bash
python -m hardening                          # audita o sistema atual
python -m hardening --root samples           # audita o exemplo vulnerável
python -m hardening --json --fail-under 80   # para CI: retorna 1 se nota < 80
pytest                                       # executa os testes automatizados
```

## ⚙️ Como funciona
Todas as checagens leem a partir de uma **raiz configurável** (`--root`), permitindo auditar um backup, uma imagem montada ou os fixtures de teste sem precisar de privilégios de `root`.

## 🗺️ Roadmap
- [ ] Mais controles CIS (`auditd`, `cron`, opções de montagem)
- [ ] Relatório HTML e modo `--fix` interativo com confirmação
- [ ] Empacotamento via `pipx`

## 👤 Autor
**Ilker Sobrinho** — estudo prático de hardening Linux, segurança defensiva e automação com Engenharia Assistida por IA.
