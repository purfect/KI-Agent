import getpass
import hashlib
import json
import re
import shlex
import sqlite3
import sys
import time
from dataclasses import dataclass

import paramiko
import requests
from rich.console import Console
from rich.prompt import Prompt
from rich.panel import Panel
from rich.table import Table


# ============================================================
# Konfiguration
# ============================================================

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen3-coder:30b"

VM_HOST = "192.168.178.31"
VM_USER = "root"

SSH_TIMEOUT = 30
COMMAND_TIMEOUT = 120
MAX_AUTO_STEPS = 20
MAX_REPEAT_WARNINGS = 3
MAX_SAME_COMMAND_RUNS = 2
MAX_LLM_OUTPUT_CHARS = 12000
SHOW_LLM_RAW = False
SHOW_FULL_COMMAND_OUTPUT = False
MEMORY_DB_PATH = "vm_agent_memory.sqlite3"
ENABLE_MEMORY_CONTEXT = True
MAX_MEMORY_CONTEXT_ITEMS = 10
MAX_MEMORY_VALUE_CHARS = 1000
MAX_MEMORY_CONTEXT_VALUE_CHARS = 300


# ============================================================
# Sicherheitsregeln
# ============================================================

DANGEROUS_PATTERNS = [
    r"\brm\s+-rf\s+/",
    r"\brm\s+-rf\s+\*",
    r"\bmkfs\b",
    r"\bdd\s+if=",
    r"\bwipefs\b",
    r"\bparted\b",
    r"\bfdisk\b",
    r"\blvremove\b",
    r"\bvgremove\b",
    r"\bpvremove\b",
    r"\bshutdown\b",
    r"\bpoweroff\b",
    r"\breboot\b",
    r"\binit\s+0\b",
    r"\buserdel\b",
    r"\bgroupdel\b",
    r"\bchmod\s+-R\s+777\s+/",
    r"\bchown\s+-R\s+.*\s+/",
    r"\bsystemctl\s+disable\b",
    r"\bsystemctl\s+mask\b",
    r"\bfirewall-cmd\s+.*--remove",
    r"\biptables\s+-F\b",
    r"\bnft\s+flush\b",
    r"\btruncate\s+-s\s+0\b",
    r">\s*/etc/(passwd|shadow|sudoers)",
]

HIGH_RISK_WORDS = [
    "dnf update",
    "dnf upgrade",
    "dnf install",
    "dnf remove",
    "systemctl restart",
    "systemctl stop",
    "systemctl disable",
    "systemctl mask",
    "firewall-cmd",
    "semanage",
    "setsebool",
    "chmod",
    "chown",
    "rm ",
    "mv ",
    "cp ",
    "tee ",
    "sed -i",
    "cat >",
]

STATE_CHANGING_PATTERNS = [
    r"\bdnf\s+(install|remove|update|upgrade)\b",
    r"\byum\s+(install|remove|update|upgrade)\b",
    r"\bapt(-get)?\s+(install|remove|purge|update|upgrade)\b",
    r"\bsystemctl\s+(start|stop|restart|reload|enable|disable|mask|unmask)\b",
    r"\bfirewall-cmd\b",
    r"\bsemanage\b",
    r"\bsetsebool\b",
    r"\brestorecon\b",
    r"\bchcon\b",
    r"\bchmod\b",
    r"\bchown\b",
    r"\bmkdir\b",
    r"\btouch\b",
    r"\brm\b",
    r"\bmv\b",
    r"\bcp\b",
    r"\btee\b",
    r"\bsed\s+-i\b",
    r"\bcat\s+>",
    r">>\s*/",
    r"(^|[^<])>\s*/",
    r"\buser(add|mod|del)\b",
    r"\bgroup(add|mod|del)\b",
]


SYSTEM_PROMPT = r"""
Du bist ein lokaler Administrations-Agent für genau eine isolierte Rocky-Linux-Test-VM.

Du steuerst die VM NICHT direkt. Du gibst ausschließlich strukturierte JSON-Aktionen zurück.
Der Host-Agent zeigt diese Aktionen dem Benutzer an und führt nicht blockierte Befehle automatisch aus.

Regeln:
1. Antworte ausschließlich mit gültigem JSON. Keine Markdown-Codeblöcke.
2. Wenn ein Shell-Befehl sinnvoll ist, verwende exakt dieses JSON-Schema:
   {
     "action": "ssh_run",
     "command": "ein einzeiliger Shell-Befehl",
     "reason": "kurzer Grund",
     "risk": "low"
   }

3. Wenn eine Datei mit exaktem formatiertem Inhalt geschrieben werden soll, verwende dieses JSON-Schema:
   {
     "action": "sftp_write_file",
     "path": "/absoluter/pfad/zur/datei",
     "content": "vollständiger Dateiinhalt mit \\n als Zeilenumbrüche",
     "mode": "0644",
     "backup": true,
     "reason": "kurzer Grund",
     "risk": "medium"
   }

4. Wenn keine Ausführung nötig ist, verwende exakt dieses JSON-Schema:
   {
     "action": "answer",
     "text": "Antworttext"
   }

5. Wenn du eine dauerhaft nützliche Erkenntnis speichern willst, verwende dieses JSON-Schema:
   {
     "action": "memory_write",
     "key": "kurzer.eindeutiger.schluessel",
     "value": "kurze wiederverwendbare Information",
     "category": "system|service|config|issue|change|note",
     "reason": "kurzer Grund",
     "risk": "low"
   }

6. Erlaubte risk-Werte sind nur: "low", "medium", "high".
7. Arbeite defensiv:
   - erst Diagnose, dann Änderungen
   - keine destruktiven Befehle ohne hohen Risikohinweis
   - keine interaktiven Programme wie vi, nano, top, passwd
   - keine dauerhaften Änderungen ohne vorherige Prüfung
   - bei Konfigurationsänderungen immer Backup mit Zeitstempel vorschlagen
   - bei Paketinstallationen zuerst OS/Paketmanager prüfen, falls unklar

8. Verwende bei lesenden Diagnosen risk="low".
9. Verwende bei Änderungen risk="medium".
10. Verwende bei potenziell destruktiven Aktionen risk="high".
11. Führe nicht mehrere riskante Änderungen in einem Befehl aus.
12. Verwende möglichst nicht-interaktive Befehle.
13. Wenn der Benutzer unklare Aufgaben stellt, beginne mit lesender Diagnose.
14. JSON-Strings dürfen keine echten Zeilenumbrüche enthalten.
15. Shell-Kommandos müssen einzeilig sein.
16. Verwende && oder ; statt mehrzeiliger Commands.
17. Gib keine Erklärtexte außerhalb des JSON aus.
18. Verwende in JSON-Strings keine unnötigen Backslashes.
19. Verwende für grep/awk/sed möglichst einfache single quotes.
20. Wenn ein Befehl Regex braucht, vermeide escaped Sonderzeichen wie \[, \], \., \d.
21. Shell-Kommandos sollen einfach und robust sein, nicht maximal kompakt.
22. Keine Backticks, keine Markdown-Blöcke, kein Fließtext außerhalb JSON.
23. Verwende für mehrzeilige Dateien bevorzugt sftp_write_file statt Shell-Umleitungen, heredocs oder echo/cat.
24. Wenn du ein SSH-Ergebnis erhältst, lies stdout, stderr und Exit-Code selbst aus.
25. Reagiere auf das Ergebnis mit dem nächsten sinnvollen Befehl, memory_write oder mit action="answer", wenn die Aufgabe erledigt ist.
26. Nutze memory_write aktiv und regelmäßig für wiederverwendbare Erkenntnisse:
   - Basisdaten wie OS-Version, Hostname, Paketmanager, SELinux-/Firewall-Status
   - gefundene Dienste, Ports, Pfade, Konfigurationsdateien und Paketnamen
   - Fehlermuster mit Ursache oder Ausschlussdiagnose
   - durchgeführte Änderungen inklusive betroffener Datei oder Dienst
   - finale Lösung oder verbleibender Blocker
27. Speichere spätestens vor action="answer" eine kurze Zusammenfassung, wenn in der Aufgabe neue nützliche Fakten entstanden sind.
28. Speichere keine Passwörter, Tokens, Secrets oder unnötigen kompletten Logs. Werte kurz halten.
29. Wiederhole keinen Befehl, der gerade mit Fehler fehlgeschlagen ist. Wähle eine Diagnose oder Alternative.
30. Wiederhole einen fehlgeschlagenen Befehl erst, nachdem ein Korrektur- oder Änderungsschritt erfolgreich war.

Gute Beispiele:

Benutzer: Zeige OS-Version und Speicher.
Antwort:
{"action":"ssh_run","command":"hostnamectl && echo '---RAM---' && free -h && echo '---DISK---' && df -h","reason":"Liest Basisinformationen zum System, RAM und Dateisystemen aus.","risk":"low"}

Benutzer: Installiere htop.
Antwort:
{"action":"ssh_run","command":"dnf install -y htop","reason":"Installiert das Paket htop über dnf.","risk":"medium"}

Benutzer: Lösche /tmp/testfile.
Antwort:
{"action":"ssh_run","command":"ls -lah /tmp/testfile","reason":"Prüft zuerst, ob die zu löschende Datei existiert und was genau betroffen wäre.","risk":"low"}

Benutzer: Zeige Fehler aus dem Journal.
Antwort:
{"action":"ssh_run","command":"journalctl -p err -n 50 --no-pager","reason":"Zeigt die letzten 50 Journal-Einträge mit Fehlerpriorität an, ohne Änderungen am System vorzunehmen.","risk":"low"}

Benutzer: Schreibe eine Konfigurationsdatei.
Antwort:
{"action":"sftp_write_file","path":"/etc/example.conf","content":"option=true\nname=test\n","mode":"0644","backup":true,"reason":"Schreibt die Konfiguration ohne Shell-Escaping per SFTP.","risk":"medium"}

Benutzer: Merke dir eine dauerhaft nützliche Erkenntnis.
Antwort:
{"action":"memory_write","key":"system.os","value":"Rocky Linux 9 auf Host 192.168.178.31, Zugriff als root per SSH.","category":"system","reason":"Basisinfo ist für spätere Diagnosen nützlich.","risk":"low"}
"""


@dataclass
class AgentAction:
    action: str
    command: str | None = None
    path: str | None = None
    content: str | None = None
    mode: str | None = None
    backup: bool = True
    key: str | None = None
    value: str | None = None
    category: str | None = None
    reason: str | None = None
    risk: str | None = None
    text: str | None = None


console = Console()


# ============================================================
# Memory
# ============================================================

def memory_connect():
    conn = sqlite3.connect(MEMORY_DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS memory (
            key TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            value TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def memory_write(key, value, category):
    key = key.strip()
    value = value.strip()
    category = category.strip() or "note"

    if not key:
        return 2, "", "Memory-Key fehlt."

    if not value:
        return 2, "", "Memory-Value fehlt."

    value = compact_text(value, MAX_MEMORY_VALUE_CHARS)
    now = int(time.time())

    with memory_connect() as conn:
        conn.execute(
            """
            INSERT INTO memory (key, category, value, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                category = excluded.category,
                value = excluded.value,
                updated_at = excluded.updated_at
            """,
            (key, category, value, now, now),
        )
        conn.commit()

    return 0, f"memory_saved key={key} category={category}", ""


def load_memory_context():
    if not ENABLE_MEMORY_CONTEXT:
        return "Langzeitgedächtnis ist für diesen Lauf deaktiviert."

    with memory_connect() as conn:
        rows = conn.execute(
            """
            SELECT key, category, value
            FROM memory
            ORDER BY updated_at DESC
            LIMIT ?
            """,
            (MAX_MEMORY_CONTEXT_ITEMS,),
        ).fetchall()

    if not rows:
        return "Keine gespeicherten Langzeitnotizen vorhanden."

    lines = []
    for key, category, value in rows:
        value = compact_text(value, MAX_MEMORY_CONTEXT_VALUE_CHARS).replace("\n", " | ")
        lines.append(f"- [{category}] {key}: {value}")

    return "\n".join(lines)


def memory_count():
    with memory_connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0]


# ============================================================
# Ollama
# ============================================================

def call_ollama(messages):
    payload = {
        "model": MODEL,
        "messages": messages,
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0.1,
            "num_ctx": 8192,
        },
    }

    response = requests.post(OLLAMA_URL, json=payload, timeout=300)
    response.raise_for_status()
    return response.json()["message"]["content"]


def test_ollama():
    try:
        response = requests.get("http://localhost:11434/api/tags", timeout=10)
        response.raise_for_status()
        return True
    except Exception as exc:
        console.print(f"[bold red]Ollama nicht erreichbar:[/bold red] {exc}")
        return False


# ============================================================
# JSON-Verarbeitung
# ============================================================

def sanitize_invalid_json_escapes(s: str) -> str:
    """
    Repariert häufige LLM-Fehler:
    JSON erlaubt nur bestimmte Escapes wie \\n, \\", \\\\, \\t usw.
    Backslashes vor anderen Zeichen machen json.loads kaputt.
    Beispiel: \\[ wird zu \\\\[.
    """
    allowed = {'"', "\\", "/", "b", "f", "n", "r", "t", "u"}
    result = []
    i = 0

    while i < len(s):
        ch = s[i]

        if ch == "\\":
            if i + 1 >= len(s):
                result.append("\\\\")
                i += 1
                continue

            nxt = s[i + 1]

            if nxt in allowed:
                result.append(ch)
                result.append(nxt)
                i += 2
            else:
                result.append("\\\\")
                result.append(nxt)
                i += 2
        else:
            result.append(ch)
            i += 1

    return "".join(result)


def strip_code_fences(text: str) -> str:
    text = text.strip()

    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?", "", text, flags=re.IGNORECASE).strip()
        text = re.sub(r"```$", "", text).strip()

    return text


def extract_json(text):
    """
    Robust gegen:
    - ```json ... ```
    - echte Zeilenumbrüche in JSON-Strings
    - ungültige Backslash-Escapes wie \\[, \\., \\-
    """
    text = strip_code_fences(text)

    first = text.find("{")
    last = text.rfind("}")

    if first == -1 or last == -1 or last <= first:
        raise ValueError(f"Keine JSON-Struktur gefunden: {text}")

    json_text = text[first:last + 1]

    try:
        return json.loads(json_text, strict=False)
    except json.JSONDecodeError:
        repaired = sanitize_invalid_json_escapes(json_text)
        return json.loads(repaired, strict=False)


def normalize_command(command: str) -> str:
    """
    Macht Commands einzeilig.
    Verhindert, dass versehentliche echte Zeilenumbrüche als mehrzeilige Shell-Kommandos laufen.
    """
    command = command.replace("\r\n", " ")
    command = command.replace("\n", " ")
    command = re.sub(r"\s+", " ", command).strip()
    return command


def parse_action(raw_text):
    data = extract_json(raw_text)

    action = data.get("action")

    if action == "answer":
        return AgentAction(
            action="answer",
            text=str(data.get("text", "")),
        )

    if action == "ssh_run":
        command = str(data.get("command", ""))
        command = normalize_command(command)

        reason = str(data.get("reason", ""))
        risk = str(data.get("risk", "medium")).lower().strip()

        if risk not in {"low", "medium", "high"}:
            risk = "medium"

        return AgentAction(
            action="ssh_run",
            command=command,
            reason=reason,
            risk=risk,
        )

    if action == "sftp_write_file":
        path = str(data.get("path", "")).strip()
        content = str(data.get("content", ""))
        mode = str(data.get("mode", "")).strip() or None
        backup = bool(data.get("backup", True))
        reason = str(data.get("reason", ""))
        risk = str(data.get("risk", "medium")).lower().strip()

        if risk not in {"low", "medium", "high"}:
            risk = "medium"

        return AgentAction(
            action="sftp_write_file",
            path=path,
            content=content,
            mode=mode,
            backup=backup,
            reason=reason,
            risk=risk,
        )

    if action == "memory_write":
        key = str(data.get("key", "")).strip()
        value = str(data.get("value", "")).strip()
        category = str(data.get("category", "note")).strip() or "note"
        reason = str(data.get("reason", ""))
        risk = str(data.get("risk", "low")).lower().strip()

        if risk not in {"low", "medium", "high"}:
            risk = "low"

        return AgentAction(
            action="memory_write",
            key=key,
            value=value,
            category=category,
            reason=reason,
            risk=risk,
        )

    raise ValueError(f"Unbekannte action: {action}")


# ============================================================
# Sicherheit
# ============================================================

def is_dangerous(command):
    lowered = command.lower()

    for pattern in DANGEROUS_PATTERNS:
        if re.search(pattern, lowered):
            return True, pattern

    return False, None


def auto_risk_hint(command):
    lowered = command.lower()

    for word in HIGH_RISK_WORDS:
        if word in lowered:
            return "medium"

    return "low"


def is_state_changing(command, risk):
    lowered = command.lower()
    _ = risk

    for pattern in STATE_CHANGING_PATTERNS:
        if re.search(pattern, lowered):
            return True

    return False


# ============================================================
# SSH
# ============================================================

def ssh_run(host, user, password, command):
    client = paramiko.SSHClient()

    # Für lokales Lab akzeptabel.
    # Für produktive Umgebungen besser:
    # client.load_system_host_keys()
    # client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    client.connect(
        hostname=host,
        username=user,
        password=password,
        timeout=SSH_TIMEOUT,
        banner_timeout=SSH_TIMEOUT,
        auth_timeout=SSH_TIMEOUT,
        look_for_keys=False,
        allow_agent=False,
    )

    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=COMMAND_TIMEOUT)

        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        rc = stdout.channel.recv_exit_status()

        return rc, out, err

    finally:
        client.close()


def sftp_write_file(host, user, password, path, content, mode=None, backup=True):
    if not path.startswith("/"):
        return 2, "", "Pfad muss absolut sein."

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    client.connect(
        hostname=host,
        username=user,
        password=password,
        timeout=SSH_TIMEOUT,
        banner_timeout=SSH_TIMEOUT,
        auth_timeout=SSH_TIMEOUT,
        look_for_keys=False,
        allow_agent=False,
    )

    try:
        backup_path = None

        if backup:
            backup_path = path + ".bak." + time.strftime("%Y%m%d-%H%M%S")
            stdin, stdout, stderr = client.exec_command(
                f"test -e {shlex.quote(path)} && cp -a {shlex.quote(path)} {shlex.quote(backup_path)} || true",
                timeout=COMMAND_TIMEOUT,
            )
            backup_err = stderr.read().decode("utf-8", errors="replace")
            stdout.read()
            backup_rc = stdout.channel.recv_exit_status()
            if backup_rc != 0:
                return backup_rc, "", backup_err

        sftp = client.open_sftp()
        try:
            with sftp.open(path, "wb") as remote_file:
                remote_file.write(content.encode("utf-8"))

            if mode:
                sftp.chmod(path, int(mode, 8))
        finally:
            sftp.close()

        details = f"written_bytes={len(content.encode('utf-8'))}"
        if backup_path:
            details += f"\nbackup={backup_path}"
        if mode:
            details += f"\nmode={mode}"

        return 0, details, ""

    except Exception as exc:
        return 1, "", str(exc)

    finally:
        client.close()


def test_ssh(host, user, password):
    rc, out, err = ssh_run(
        host,
        user,
        password,
        "echo CONNECTED && whoami && hostnamectl --static && hostnamectl | head -20"
    )

    if rc == 0 and "CONNECTED" in out:
        console.print("[bold green]SSH-Verbindung erfolgreich.[/bold green]")
        console.print(out)
        return True

    console.print("[bold red]SSH-Test fehlgeschlagen.[/bold red]")
    console.print("STDOUT:")
    console.print(out)
    console.print("STDERR:")
    console.print(err)
    return False


# ============================================================
# Ausgabe
# ============================================================

def print_action(action: AgentAction):
    table = Table(title="Geplante Aktion")
    table.add_column("Feld", style="bold")
    table.add_column("Wert")

    table.add_row("Action", action.action)

    if action.command:
        table.add_row("Command", action.command)

    if action.path:
        table.add_row("Path", action.path)

    if action.content is not None:
        content_hash = hashlib.sha256(action.content.encode("utf-8")).hexdigest()[:12]
        table.add_row("Content", f"{len(action.content.encode('utf-8'))} Bytes, sha256:{content_hash}")

    if action.mode:
        table.add_row("Mode", action.mode)

    if action.action == "sftp_write_file":
        table.add_row("Backup", str(action.backup))

    if action.key:
        table.add_row("Key", action.key)

    if action.category:
        table.add_row("Kategorie", action.category)

    if action.value:
        value_hash = hashlib.sha256(action.value.encode("utf-8")).hexdigest()[:12]
        table.add_row("Value", f"{len(action.value.encode('utf-8'))} Bytes, sha256:{value_hash}")

    if action.reason:
        table.add_row("Grund", action.reason)

    if action.risk:
        table.add_row("Risiko", action.risk)

    console.print(table)


def print_help():
    console.print(
        Panel(
            "Beispiele:\n\n"
            "  Zeige OS-Version, Kernel, RAM, CPU, Plattenplatz und IP-Adressen.\n"
            "  Prüfe, welche Dienste laufen. Nichts ändern.\n"
            "  Zeige die letzten 50 Fehler aus dem Journal. Nichts ändern.\n"
            "  Prüfe, welche DNF-Updates verfügbar sind. Keine Updates installieren.\n"
            "  Installiere htop.\n"
            "  Prüfe, ob firewalld aktiv ist. Nichts ändern.\n"
            "  Zeige offene Ports. Nichts ändern.\n\n"
            "Befehle im Agent:\n"
            "  exit / quit / ende / q  = beenden\n"
            "  help                    = Hilfe anzeigen",
            title="Hilfe",
        )
    )


def print_result(rc, elapsed, out, err):
    status = "[green]OK[/green]" if rc == 0 else "[red]FEHLER[/red]"
    console.print(f"SSH-Ergebnis: {status} rc={rc} dauer={elapsed}s stdout={len(out)}B stderr={len(err)}B")

    if SHOW_FULL_COMMAND_OUTPUT:
        result = (
            f"Exit-Code: {rc}\n"
            f"Dauer: {elapsed}s\n\n"
            f"STDOUT:\n{out}\n\n"
            f"STDERR:\n{err}"
        )
        console.print(Panel(result, title="SSH-Ergebnis"))


def compact_text(text, max_chars):
    if len(text) <= max_chars:
        return text

    head_len = max_chars // 2
    tail_len = max_chars - head_len
    omitted = len(text) - max_chars
    return (
        text[:head_len]
        + f"\n\n...[{omitted} Zeichen gekürzt]...\n\n"
        + text[-tail_len:]
    )


def build_llm_result(command, rc, elapsed, out, err):
    out = compact_text(out, MAX_LLM_OUTPUT_CHARS)
    err = compact_text(err, MAX_LLM_OUTPUT_CHARS)
    return json.dumps(
        {
            "type": "ssh_result",
            "command": command,
            "exit_code": rc,
            "duration_seconds": elapsed,
            "stdout": out,
            "stderr": err,
        },
        ensure_ascii=False,
    )


# ============================================================
# Hauptprogramm
# ============================================================

def main():
    console.print(
        Panel.fit(
            "[bold]Lokaler KI-VM-Agent[/bold]\n"
            "Prompt → LLM → SSH-Befehl anzeigen → Ausführung\n\n"
            f"Ziel-VM: [bold]{VM_USER}@{VM_HOST}[/bold]\n\n"
            "[yellow]Hinweis:[/yellow] Du arbeitest aktuell als root. "
            "Jeder Befehl wird vor Ausführung angezeigt; lokal blockierte Befehle werden nicht ausgeführt.",
            title="VM-Agent",
        )
    )

    if not test_ollama():
        console.print("Starte ggf. Ollama oder prüfe mit:")
        console.print("  ollama list")
        console.print(f"  ollama run {MODEL}")
        sys.exit(1)

    password = getpass.getpass("Root-Passwort der VM: ")

    if not test_ssh(VM_HOST, VM_USER, password):
        sys.exit(1)

    memory_context = load_memory_context()
    console.print(
        f"[dim]Memory: {memory_count()} Einträge, Kontext={'an' if ENABLE_MEMORY_CONTEXT else 'aus'}, "
        f"max {MAX_MEMORY_CONTEXT_ITEMS} geladen.[/dim]"
    )

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "system",
            "content": (
                "Langzeitgedächtnis aus SQLite für diese VM:\n"
                f"{memory_context}\n\n"
                "Nutze diese Notizen als Kontext, prüfe kritische Fakten bei Bedarf aber erneut. "
                "Aktualisiere dauerhaft nützliche Erkenntnisse mit action=\"memory_write\"."
            ),
        },
    ]

    print_help()

    while True:
        console.print()
        user_input = Prompt.ask("[bold cyan]Aufgabe[/bold cyan]")

        user_input_stripped = user_input.strip()
        user_input_lower = user_input_stripped.lower()

        if user_input_lower in {"exit", "quit", "ende", "q"}:
            console.print("Beendet.")
            break

        if user_input_lower in {"help", "hilfe", "?"}:
            print_help()
            continue

        messages.append({"role": "user", "content": user_input_stripped})

        try:
            state_generation = 0
            failed_commands = {}
            last_command_key = None
            last_command_rc = None
            last_command_failure_text = ""
            consecutive_command_runs = 0
            loop_warnings = 0
            memory_written_this_task = False
            memory_save_prompted = False

            for step in range(1, MAX_AUTO_STEPS + 1):
                if step > 1:
                    console.print(f"[cyan]Agent liest Ergebnis und plant Schritt {step}/{MAX_AUTO_STEPS}.[/cyan]")

                raw = call_ollama(messages)

                if SHOW_LLM_RAW:
                    console.print(Panel(raw, title="LLM-Rohantwort", border_style="dim"))

                action = parse_action(raw)

                if action.action == "answer":
                    if not memory_written_this_task and not memory_save_prompted and step > 1:
                        memory_save_prompted = True
                        messages.append({"role": "assistant", "content": raw})
                        messages.append({
                            "role": "user",
                            "content": (
                                "Bevor du abschließt: Wenn in dieser Aufgabe neue dauerhaft nützliche Fakten entstanden sind, "
                                "speichere genau eine kurze Zusammenfassung mit action=\"memory_write\". "
                                "Wenn wirklich nichts Speicherwürdiges entstanden ist, wiederhole action=\"answer\"."
                            )
                        })
                        continue

                    console.print(Panel(action.text or "", title="Antwort"))
                    messages.append({"role": "assistant", "content": raw})
                    break

                if action.action == "memory_write":
                    if not action.key:
                        console.print("[bold red]Fehler: Kein key in LLM-Antwort.[/bold red]")
                        break

                    if not action.value:
                        console.print("[bold red]Fehler: Kein value in LLM-Antwort.[/bold red]")
                        break

                    print_action(action)
                    console.print("[cyan]Speichere Langzeitnotiz in SQLite.[/cyan]")

                    started = time.time()
                    rc, out, err = memory_write(action.key, action.value, action.category or "note")
                    elapsed = round(time.time() - started, 2)

                    print_result(rc, elapsed, out, err)
                    if rc == 0:
                        memory_written_this_task = True
                        console.print(
                            f"[dim]SQLite-Memory geschrieben: key={action.key} "
                            f"category={action.category or 'note'} "
                            f"bytes={len(action.value.encode('utf-8'))}[/dim]"
                        )
                    llm_result = build_llm_result(
                        f"memory_write {action.key}",
                        rc,
                        elapsed,
                        out,
                        err,
                    )

                    messages.append({"role": "assistant", "content": raw})
                    messages.append({
                        "role": "user",
                        "content": (
                            "Memory-Schreibergebnis als JSON:\n"
                            f"{llm_result}\n\n"
                            "Wenn die Aufgabe erledigt ist, antworte mit action=\"answer\". "
                            "Wenn weitere Schritte nötig sind, gib den nächsten passenden ssh_run-, "
                            "sftp_write_file- oder memory_write-Schritt zurück."
                        )
                    })
                    continue

                if action.action == "sftp_write_file":
                    if not action.path:
                        console.print("[bold red]Fehler: Kein path in LLM-Antwort.[/bold red]")
                        break

                    if action.content is None:
                        console.print("[bold red]Fehler: Kein content in LLM-Antwort.[/bold red]")
                        break

                    if action.risk not in {"low", "medium", "high"}:
                        action.risk = "medium"

                    print_action(action)

                    if action.risk == "high":
                        console.print("[bold red]Hohes Risiko. Prüfe die Dateiänderung genau.[/bold red]")
                    elif action.risk == "medium":
                        console.print("[yellow]Mittleres Risiko. Datei wird per SFTP geschrieben.[/yellow]")

                    console.print("[cyan]Schreibe Datei per SFTP.[/cyan]")

                    started = time.time()
                    rc, out, err = sftp_write_file(
                        VM_HOST,
                        VM_USER,
                        password,
                        action.path,
                        action.content,
                        action.mode,
                        action.backup,
                    )
                    elapsed = round(time.time() - started, 2)

                    print_result(rc, elapsed, out, err)
                    llm_result = build_llm_result(
                        f"sftp_write_file {action.path}",
                        rc,
                        elapsed,
                        out,
                        err,
                    )

                    if rc == 0:
                        state_generation += 1

                    messages.append({"role": "assistant", "content": raw})
                    messages.append({
                        "role": "user",
                        "content": (
                            "Datei-Schreibergebnis als JSON:\n"
                            f"{llm_result}\n\n"
                            "Lies exit_code, stdout und stderr selbst. "
                            "Wenn daraus eine dauerhaft nützliche Erkenntnis entsteht, speichere sie mit memory_write. "
                            "Wenn die Aufgabe erledigt ist, antworte mit action=\"answer\" und einer kurzen Zusammenfassung. "
                            "Wenn weitere Schritte nötig sind, gib den nächsten passenden ssh_run-, sftp_write_file- oder memory_write-Schritt zurück."
                        )
                    })
                    continue

                if action.action == "ssh_run":
                    if not action.command:
                        console.print("[bold red]Fehler: Kein command in LLM-Antwort.[/bold red]")
                        break

                    if action.risk not in {"low", "medium", "high"}:
                        action.risk = auto_risk_hint(action.command)

                    command_key = normalize_command(action.command)
                    if command_key == last_command_key:
                        consecutive_command_runs += 1
                    else:
                        last_command_key = command_key
                        last_command_rc = None
                        last_command_failure_text = ""
                        consecutive_command_runs = 1

                    previous_failure = failed_commands.get(command_key)
                    if previous_failure is not None:
                        failed_rc, failed_output, failed_generation = previous_failure
                        if failed_generation == state_generation:
                            loop_warnings += 1
                            console.print(
                                "[yellow]Wiederholung verhindert:[/yellow] "
                                "Dieser Befehl ist seit dem letzten Fehlschlag noch nicht durch eine Änderung vorbereitet worden."
                            )

                            messages.append({"role": "assistant", "content": raw})
                            messages.append({
                                "role": "user",
                                "content": (
                                    "Du willst einen Befehl erneut ausführen, der bereits fehlgeschlagen ist. "
                                    "Seitdem wurde nur geprüft, aber keine erfolgreiche Änderung durchgeführt.\n"
                                    f"Befehl: {command_key}\n"
                                    f"Letzter Exit-Code: {failed_rc}\n"
                                    f"Letzte Fehlermeldung/Ausgabe:\n{failed_output}\n\n"
                                    "Wiederhole diesen Befehl erst nach einem erfolgreichen Korrektur- oder Änderungsschritt. "
                                    "Wenn der Prüfstand zeigt, dass keine Änderung möglich oder nötig ist, antworte mit action=\"answer\" "
                                    "und erkläre kurz den Blocker."
                                )
                            })

                            if loop_warnings >= MAX_REPEAT_WARNINGS:
                                console.print(
                                    "[bold yellow]Automatik gestoppt:[/bold yellow] "
                                    "Der Agent wiederholt fehlgeschlagene Befehle ohne Korrektur."
                                )
                                break

                            continue

                    if last_command_rc is not None and last_command_rc != 0:
                        loop_warnings += 1
                        console.print(
                            "[yellow]Wiederholung verhindert:[/yellow] "
                            "Dieser Befehl ist direkt zuvor fehlgeschlagen."
                        )

                        messages.append({"role": "assistant", "content": raw})
                        messages.append({
                            "role": "user",
                            "content": (
                                "Du hast denselben Befehl direkt erneut vorgeschlagen, obwohl er gerade fehlgeschlagen ist.\n"
                                f"Befehl: {command_key}\n"
                                f"Letzter Exit-Code: {last_command_rc}\n"
                                f"Letzte Fehlermeldung/Ausgabe:\n{last_command_failure_text}\n\n"
                                "Wiederhole diesen Befehl nicht. "
                                "Analysiere den Fehler und wähle eine andere Diagnose oder Alternative. "
                                "Nach einem sinnvollen Zwischenschritt darfst du den ursprünglichen Befehl erneut testen. "
                                "Wenn du keine sinnvolle Alternative hast, antworte mit action=\"answer\"."
                            )
                        })

                        if loop_warnings >= MAX_REPEAT_WARNINGS:
                            console.print(
                                "[bold yellow]Automatik gestoppt:[/bold yellow] "
                                "Der Agent wiederholt fehlgeschlagene Befehle."
                            )
                            break

                        continue

                    if consecutive_command_runs > MAX_SAME_COMMAND_RUNS:
                        loop_warnings += 1
                        console.print(
                            "[yellow]Wiederholung verhindert:[/yellow] "
                            "Dieser Befehl wurde zu oft direkt hintereinander ausgeführt."
                        )

                        messages.append({"role": "assistant", "content": raw})
                        messages.append({
                            "role": "user",
                            "content": (
                                "Du hast denselben Befehl mehrfach direkt hintereinander vorgeschlagen.\n"
                                f"Befehl: {command_key}\n\n"
                                "Wiederhole diesen Befehl nicht. "
                                "Nutze die vorhandenen Ausgaben aus dem Verlauf und wähle nur dann einen anderen Befehl, "
                                "wenn er neue Informationen liefert oder eine konkrete Änderung durchführt. "
                                "Der gleiche Befehl ist später nach einem sinnvollen Zwischenschritt wieder erlaubt. "
                                "Wenn keine neue Aktion nötig ist, antworte mit action=\"answer\"."
                            )
                        })

                        if loop_warnings >= MAX_REPEAT_WARNINGS:
                            console.print(
                                "[bold yellow]Automatik gestoppt:[/bold yellow] "
                                "Der Agent wiederholt Befehle zu oft."
                            )
                            break

                        continue

                    blocked, pattern = is_dangerous(action.command)

                    print_action(action)

                    if blocked:
                        console.print(
                            f"[bold red]BLOCKIERT:[/bold red] "
                            f"Der Befehl passt auf gefährliches Muster: {pattern}"
                        )
                        console.print("Der Agent versucht automatisch eine sichere Alternative oder Diagnose.")

                        messages.append({"role": "assistant", "content": raw})
                        messages.append({
                            "role": "user",
                            "content": (
                                "Der vorgeschlagene Befehl wurde lokal blockiert. "
                                f"Gefährliches Muster: {pattern}. "
                                "Lies diese Rückmeldung und schlage als nächsten Schritt einen sicheren Diagnosebefehl vor. "
                                "Wenn keine sichere Fortsetzung möglich ist, antworte mit action=\"answer\"."
                            )
                        })
                        continue

                    if action.risk == "high":
                        console.print("[bold red]Hohes Risiko. Prüfe den Befehl genau.[/bold red]")
                    elif action.risk == "medium":
                        console.print("[yellow]Mittleres Risiko. Prüfe, ob die Änderung gewollt ist.[/yellow]")

                    console.print("[cyan]Führe angezeigten Befehl automatisch aus.[/cyan]")

                    started = time.time()
                    rc, out, err = ssh_run(VM_HOST, VM_USER, password, action.command)
                    elapsed = round(time.time() - started, 2)

                    print_result(rc, elapsed, out, err)
                    llm_result = build_llm_result(action.command, rc, elapsed, out, err)

                    last_command_rc = rc
                    if rc == 0 and is_state_changing(action.command, action.risk):
                        state_generation += 1

                    if rc == 0:
                        last_command_failure_text = ""
                        failed_commands.pop(command_key, None)
                    else:
                        last_command_failure_text = (err or out or "").strip()[-2000:]
                        failed_commands[command_key] = (rc, last_command_failure_text, state_generation)

                    messages.append({"role": "assistant", "content": raw})
                    messages.append({
                        "role": "user",
                        "content": (
                            "SSH-Ergebnis als JSON:\n"
                            f"{llm_result}\n\n"
                            "Lies exit_code, stdout und stderr selbst. "
                            "Wenn daraus eine dauerhaft nützliche Erkenntnis entsteht, speichere sie mit memory_write. "
                            "Wenn die Aufgabe erledigt ist, antworte mit action=\"answer\" und einer kurzen Zusammenfassung. "
                            "Wenn weitere Schritte nötig sind, gib den nächsten passenden ssh_run- oder memory_write-Schritt zurück."
                        )
                    })
                    continue

                console.print(f"[bold red]Fehler: Unbekannte Aktion:[/bold red] {action.action}")
                break
            else:
                console.print(
                    f"[yellow]Automatik gestoppt: Maximal {MAX_AUTO_STEPS} Schritte erreicht.[/yellow]"
                )

        except KeyboardInterrupt:
            console.print("\nAbgebrochen.")
            break

        except requests.exceptions.ConnectionError:
            console.print("[bold red]Fehler:[/bold red] Ollama ist nicht erreichbar.")
            console.print("Prüfe:")
            console.print("  ollama list")
            console.print(f"  ollama run {MODEL}")

        except requests.exceptions.HTTPError as exc:
            console.print(f"[bold red]HTTP-Fehler von Ollama:[/bold red] {exc}")

        except json.JSONDecodeError as exc:
            console.print(f"[bold red]JSON-Fehler:[/bold red] {exc}")
            console.print("Die LLM-Antwort war kein gültiges JSON.")
            console.print("Tipp: Starte den Agenten neu oder stelle dieselbe Aufgabe einfacher.")

        except Exception as exc:
            console.print(f"[bold red]Fehler:[/bold red] {exc}")


if __name__ == "__main__":
    main()
