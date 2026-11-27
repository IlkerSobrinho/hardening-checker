# 🔒 Hardening Checker

Auditoria de hardening para servidores **Linux** inspirada em CIS Benchmarks (versão enxuta). Python puro, sem dependências, só leitura (não altera nada).

## Verificações
| Área | Exemplos |
|---|---|
| **SSH** | `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`, timeout ocioso (suporta `sshd_config.d`) |
| **Arquivos** | permissões de `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `sshd_config` |
| **Contas** | UID 0 duplicado (backdoor), senhas vazias |
| **Kernel/Rede** | `ip_forward`, SYN cookies, redirects ICMP, `rp_filter`, ASLR |
| **Serviços** | firewall instalado, atualizações automáticas |

Cada falha mostra o comando de correção. A nota (0–100) é ponderada por severidade.

## Uso
```bash
python -m hardening                          # audita o sistema atual
python -m hardening --root samples           # audita o exemplo vulnerável
python -m hardening --json --fail-under 80   # para CI: retorna 1 se nota < 80
pytest
```

## Como funciona
Todas as checagens leem a partir de uma **raiz configurável** (`--root`), então dá para auditar um backup, uma imagem montada ou os fixtures de teste sem precisar de root.

## Roadmap
- [ ] Mais controles CIS (auditd, cron, mount options)
- [ ] Relatório HTML e modo `--fix` com confirmação
- [ ] Empacotamento via `pipx`

Feito por **Ilker Sobrinho**.
