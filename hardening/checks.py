"""Verificações de hardening para Linux. Todas leem a partir de uma raiz (--root),
o que permite auditar um sistema real ('/') ou uma cópia/fixture para testes."""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

PASS, FAIL, WARN, SKIP = "PASS", "FAIL", "WARN", "SKIP"
WEIGHT = {"high": 5, "medium": 3, "low": 1}


@dataclass
class Result:
    id: str
    title: str
    status: str
    severity: str
    detail: str = ""
    fix: str = ""


def _read(root: Path, rel: str) -> str | None:
    p = root / rel.lstrip("/")
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def sshd_config(root: Path) -> dict[str, str]:
    """Primeira ocorrência de cada diretiva vale no sshd (inclui sshd_config.d)."""
    texts = []
    d = root / "etc/ssh/sshd_config.d"
    if d.is_dir():
        texts += [f.read_text(errors="replace") for f in sorted(d.glob("*.conf"))]
    main = _read(root, "etc/ssh/sshd_config")
    if main:
        texts.append(main)
    cfg: dict[str, str] = {}
    for t in texts:
        for line in t.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                key = parts[0].lower()
                if key == "match":
                    break  # ignora diretivas condicionais dentro de blocos Match
                cfg.setdefault(key, parts[1].strip().lower())
    return cfg


def check_ssh(root: Path) -> list[Result]:
    cfg = sshd_config(root)
    if not cfg:
        return [Result("SSH-000", "sshd_config encontrado", SKIP, "low", "SSH não instalado/configurado")]
    out = []

    def rule(id_, title, key, ok, default, sev, fix):
        v = cfg.get(key, default)
        out.append(Result(id_, title, PASS if ok(v) else FAIL, sev, f"{key} = {v}",
                          "" if ok(v) else fix))

    rule("SSH-001", "Login root via SSH desabilitado", "permitrootlogin",
         lambda v: v in ("no", "prohibit-password", "without-password"), "prohibit-password", "high",
         "PermitRootLogin no")
    rule("SSH-002", "Autenticação por senha desabilitada", "passwordauthentication",
         lambda v: v == "no", "yes", "high", "PasswordAuthentication no  (use chaves)")
    rule("SSH-003", "Senhas vazias proibidas", "permitemptypasswords", lambda v: v == "no", "no", "high",
         "PermitEmptyPasswords no")
    rule("SSH-004", "MaxAuthTries <= 4", "maxauthtries",
         lambda v: v.isdigit() and int(v) <= 4, "6", "medium", "MaxAuthTries 3")
    rule("SSH-005", "X11Forwarding desabilitado", "x11forwarding", lambda v: v == "no", "no", "low",
         "X11Forwarding no")
    rule("SSH-006", "Protocolo SSH 2", "protocol", lambda v: v == "2", "2", "medium", "Protocol 2")
    rule("SSH-007", "ClientAliveInterval definido (timeout de sessão ociosa)", "clientaliveinterval",
         lambda v: v.isdigit() and 0 < int(v) <= 600, "0", "low", "ClientAliveInterval 300")
    return out


def _mode(root: Path, rel: str):
    p = root / rel.lstrip("/")
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None


def check_files(root: Path) -> list[Result]:
    out = []
    if os.name == "nt":  # permissões POSIX não se aplicam
        return [Result("FILE-000", "Permissões de arquivos", SKIP, "low", "Somente em Linux")]
    limits = {"etc/shadow": (0o640, "high", "FILE-001"), "etc/gshadow": (0o640, "high", "FILE-002"),
              "etc/passwd": (0o644, "medium", "FILE-003"), "etc/ssh/sshd_config": (0o644, "medium", "FILE-004")}
    for rel, (maxm, sev, id_) in limits.items():
        m = _mode(root, rel)
        if m is None:
            continue
        bad = m & ~maxm
        out.append(Result(id_, f"Permissões de /{rel} <= {oct(maxm)[2:]}", FAIL if bad else PASS, sev,
                          f"modo atual {oct(m)[2:]}", f"chmod {oct(maxm)[2:]} /{rel}" if bad else ""))
    return out


def check_accounts(root: Path) -> list[Result]:
    out = []
    passwd = _read(root, "etc/passwd")
    if passwd:
        uid0 = [l.split(":")[0] for l in passwd.splitlines()
                if l.count(":") >= 3 and l.split(":")[2] == "0"]
        extra = [u for u in uid0 if u != "root"]
        out.append(Result("ACC-001", "Apenas 'root' possui UID 0", FAIL if extra else PASS, "high",
                          ("UID 0 extra: " + ", ".join(extra)) if extra else "ok",
                          "Remova/altere o UID das contas extras" if extra else ""))
    shadow = _read(root, "etc/shadow")
    if shadow:
        empty = [l.split(":")[0] for l in shadow.splitlines()
                 if l.count(":") >= 1 and l.split(":")[1] == ""]
        out.append(Result("ACC-002", "Nenhuma conta com senha vazia", FAIL if empty else PASS, "high",
                          ("Contas: " + ", ".join(empty)) if empty else "ok",
                          "passwd -l <usuario>  ou defina uma senha" if empty else ""))
    return out


def check_sysctl(root: Path) -> list[Result]:
    text = ""
    for rel in ["etc/sysctl.conf"] + [f"etc/sysctl.d/{p.name}" for p in
                                       sorted((root / "etc/sysctl.d").glob("*.conf"))
                                       if (root / "etc/sysctl.d").is_dir()]:
        text += (_read(root, rel) or "") + "\n"
    if not text.strip():
        return [Result("NET-000", "Parâmetros de kernel (sysctl)", SKIP, "low", "sem configuração em /etc/sysctl*")]
    kv = {}
    for l in text.splitlines():
        m = re.match(r"\s*([\w.]+)\s*=\s*(\S+)", l)
        if m and not l.strip().startswith("#"):
            kv[m[1]] = m[2]
    want = [("NET-001", "Sem IP forwarding", "net.ipv4.ip_forward", "0", "medium"),
            ("NET-002", "SYN cookies ativos", "net.ipv4.tcp_syncookies", "1", "medium"),
            ("NET-003", "Rejeita redirects ICMP", "net.ipv4.conf.all.accept_redirects", "0", "medium"),
            ("NET-004", "rp_filter ativo (anti-spoofing)", "net.ipv4.conf.all.rp_filter", "1", "medium"),
            ("NET-005", "ASLR completo", "kernel.randomize_va_space", "2", "high")]
    return [Result(i, t, PASS if kv.get(k) == v else FAIL, s, f"{k} = {kv.get(k, '(não definido)')}",
                   "" if kv.get(k) == v else f"{k} = {v}") for i, t, k, v, s in want]


def check_services(root: Path) -> list[Result]:
    out = []
    has_fw = any((root / p).exists() for p in ("usr/sbin/ufw", "usr/sbin/nft", "usr/sbin/firewalld", "sbin/iptables",
                                               "usr/sbin/iptables"))
    ufw_conf = _read(root, "etc/ufw/ufw.conf")
    ufw_disabled = bool(ufw_conf and re.search(r"^\s*ENABLED\s*=\s*no\b", ufw_conf, re.I | re.M))
    if has_fw and ufw_disabled:
        out.append(Result("SVC-001", "Firewall instalado e ativo (ufw/nftables/firewalld/iptables)",
                          FAIL, "high", "UFW instalado, mas ENABLED=no em /etc/ufw/ufw.conf",
                          "sudo ufw enable"))
    else:
        out.append(Result("SVC-001", "Firewall instalado (ufw/nftables/firewalld/iptables)",
                          PASS if has_fw else FAIL, "high", "encontrado" if has_fw else "nenhum encontrado",
                          "" if has_fw else "sudo apt install ufw && sudo ufw enable"))
    upd = any((root / p).exists() for p in ("etc/apt/apt.conf.d/20auto-upgrades", "etc/dnf/automatic.conf"))
    out.append(Result("SVC-002", "Atualizações automáticas de segurança", PASS if upd else WARN, "medium",
                      "configurado" if upd else "não encontrado",
                      "" if upd else "sudo apt install unattended-upgrades"))
    return out


ALL = [check_ssh, check_files, check_accounts, check_sysctl, check_services]


def run_all(root: Path) -> list[Result]:
    res: list[Result] = []
    for c in ALL:
        res += c(root)
    return res


def score(results: list[Result]) -> int:
    scored = [r for r in results if r.status in (PASS, FAIL, WARN)]
    total = sum(WEIGHT[r.severity] for r in scored)
    got = sum(WEIGHT[r.severity] * (1 if r.status == PASS else 0.5 if r.status == WARN else 0) for r in scored)
    return round(100 * got / total) if total else 0
