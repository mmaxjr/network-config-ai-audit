"""
Auditoria de configuração de switches/roteadores (Cisco IOS / MikroTik
RouterOS) usando IA gratuita (Groq) para apontar riscos de segurança e
inconsistências entre dispositivos.

Requisitos:
    pip install groq requests pyyaml
    pip install netmiko          # só se for buscar config via SSH

Modo 1 — configs já exportadas (mais simples, não precisa acesso à rede):
    python config_audit.py --configs-dir ./configs

Modo 2 — buscar via SSH direto dos equipamentos:
    python config_audit.py --inventory inventory.yaml

inventory.yaml (exemplo):
    - host: 10.0.0.1
      device_type: cisco_ios
      username: admin
      password: "SENHA"
    - host: 10.0.0.2
      device_type: mikrotik_routeros
      username: admin
      password: "SENHA"

Groq API key gratuita em: https://console.groq.com/keys
"""

import argparse
import glob
import json
import os
import re
import time

import requests
import yaml
from groq import Groq

GROQ_MODEL = "llama-3.3-70b-versatile"
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
MAX_CONFIG_CHARS = 12000  # trunca configs gigantes antes de mandar pra IA

groq_client = Groq(api_key=os.environ["GROQ_API_KEY"])


# --- Coleta de configs ---------------------------------------------------------
def load_local_configs(configs_dir):
    configs = {}
    for path in sorted(glob.glob(os.path.join(configs_dir, "*.txt"))):
        hostname = os.path.splitext(os.path.basename(path))[0]
        with open(path, "r", errors="ignore") as f:
            configs[hostname] = f.read()
    return configs


def fetch_configs_via_ssh(inventory_path):
    """Usa netmiko para logar em cada equipamento do inventário e puxar a config."""
    from netmiko import ConnectHandler  # import local: só precisa se usar esse modo

    with open(inventory_path) as f:
        inventory = yaml.safe_load(f)

    configs = {}
    for device in inventory:
        hostname = device["host"]
        print(f"[ssh] conectando em {hostname}...")
        conn = ConnectHandler(**device)
        if device["device_type"].startswith("cisco"):
            output = conn.send_command("show running-config")
        else:  # mikrotik_routeros e afins
            output = conn.send_command("export")
        conn.disconnect()
        configs[hostname] = output
    return configs


# --- Extração de fatos-chave (regex simples, sem IA) ---------------------------
def extract_facts(config_text):
    facts = {
        "ntp_servers": sorted(set(re.findall(r"ntp server (\S+)", config_text, re.I))),
        "snmp_communities": sorted(set(re.findall(r"snmp-server community (\S+)", config_text, re.I))),
        "telnet_enabled": bool(re.search(r"transport input[^\n]*telnet", config_text, re.I))
        or "telnet" in config_text.lower() and "disable" not in config_text.lower(),
        "ssh_only": bool(re.search(r"transport input ssh\b", config_text, re.I)),
        "enable_secret_present": bool(re.search(r"enable secret", config_text, re.I)),
        "aaa_configured": bool(re.search(r"aaa new-model", config_text, re.I)),
        "logging_configured": bool(re.search(r"logging (host|server|buffered)", config_text, re.I)),
    }
    return facts


# --- IA: auditoria por dispositivo ----------------------------------------------
def audit_device_with_ai(hostname, config_text):
    trimmed = config_text[:MAX_CONFIG_CHARS]
    prompt = f"""Você é um engenheiro de segurança de redes revisando a
configuração do equipamento "{hostname}". Aponte riscos de segurança e
más práticas encontradas (ex: telnet habilitado, senha em texto plano,
SNMP community padrão "public"/"private", ausência de logging remoto,
ausência de AAA, ACLs abertas demais, portas de gerência expostas, etc).

Responda em JSON puro, formato:
{{
  "achados": [
    {{"categoria": "...", "descricao": "...", "severidade": "baixa|media|alta", "recomendacao": "..."}}
  ]
}}

Se a config estiver bem configurada, retorne "achados": [].

Configuração:
{trimmed}
"""
    completion = groq_client.chat.completions.create(
        model=GROQ_MODEL,
        messages=[{"role": "user", "content": prompt}],
        temperature=0.2,
        response_format={"type": "json_object"},
    )
    return json.loads(completion.choices[0].message.content)["achados"]


# --- IA: inconsistências entre dispositivos -------------------------------------
def check_consistency_with_ai(facts_by_host):
    prompt = f"""Você é um engenheiro de redes comparando fatos extraídos da
configuração de vários equipamentos da mesma rede. Aponte inconsistências
entre eles (ex: servidores NTP diferentes, um equipamento com telnet
habilitado enquanto outros só SSH, community SNMP diferente em cada um,
alguns com logging configurado e outros não).

Responda em JSON puro:
{{
  "inconsistencias": [
    {{"descricao": "...", "dispositivos_envolvidos": ["..."], "severidade": "baixa|media|alta"}}
  ]
}}

Fatos por dispositivo:
{json.dumps(facts_by_host, indent=2, ensure_ascii=False)}
"""
    completion = groq_client.chat.completions.create(
        model=GROQ_MODEL,
        messages=[{"role": "user", "content": prompt}],
        temperature=0.2,
        response_format={"type": "json_object"},
    )
    return json.loads(completion.choices[0].message.content)["inconsistencias"]


# --- Saída -----------------------------------------------------------------------
def write_markdown_report(per_device_findings, inconsistencies, out_path):
    lines = [f"# Auditoria de configuração de rede — {time.strftime('%Y-%m-%d')}", ""]

    lines.append("## Inconsistências entre dispositivos")
    if inconsistencies:
        for inc in inconsistencies:
            devs = ", ".join(inc["dispositivos_envolvidos"])
            lines.append(f"- **[{inc['severidade'].upper()}]** {inc['descricao']} _(dispositivos: {devs})_")
    else:
        lines.append("Nenhuma inconsistência relevante encontrada.")
    lines.append("")

    for hostname, achados in per_device_findings.items():
        lines.append(f"## {hostname}")
        if not achados:
            lines.append("Nenhum achado — configuração ok.")
        for a in achados:
            lines.append(
                f"- **[{a['severidade'].upper()}] {a['categoria']}** — {a['descricao']} "
                f"_(recomendação: {a['recomendacao']})_"
            )
        lines.append("")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def send_telegram_summary(per_device_findings, inconsistencies):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return

    total_graves = sum(
        1 for achados in per_device_findings.values() for a in achados if a["severidade"] in ("media", "alta")
    )
    total_graves += sum(1 for i in inconsistencies if i["severidade"] in ("media", "alta"))

    text = (
        f"🔧 *Auditoria de configuração de rede*\n"
        f"{len(per_device_findings)} dispositivo(s) analisados.\n"
        f"Achados de severidade média/alta: {total_graves}\n"
        f"Inconsistências entre dispositivos: {len(inconsistencies)}"
    )
    requests.post(
        f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
        json={"chat_id": TELEGRAM_CHAT_ID, "text": text, "parse_mode": "Markdown"},
        timeout=10,
    )


# --- Main -----------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Auditoria de config de rede com IA")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--configs-dir", help="Pasta com arquivos <hostname>.txt já exportados")
    group.add_argument("--inventory", help="YAML com lista de equipamentos pra buscar via SSH")
    parser.add_argument("--out", default="auditoria_rede.md")
    args = parser.parse_args()

    if args.configs_dir:
        configs = load_local_configs(args.configs_dir)
    else:
        configs = fetch_configs_via_ssh(args.inventory)

    if not configs:
        print("Nenhuma configuração encontrada.")
        return

    per_device_findings = {}
    facts_by_host = {}

    for hostname, config_text in configs.items():
        print(f"[audit] analisando {hostname}...")
        per_device_findings[hostname] = audit_device_with_ai(hostname, config_text)
        facts_by_host[hostname] = extract_facts(config_text)

    inconsistencies = check_consistency_with_ai(facts_by_host) if len(configs) > 1 else []

    write_markdown_report(per_device_findings, inconsistencies, args.out)
    send_telegram_summary(per_device_findings, inconsistencies)

    print(f"Relatorio gerado em {args.out}")


if __name__ == "__main__":
    main()
