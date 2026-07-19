# Network Config AI Audit

Script que lê configurações de switches/roteadores (Cisco IOS, MikroTik
RouterOS) — de arquivos já exportados ou direto via SSH — e usa uma IA
gratuita (Groq / Llama 3.3) pra apontar riscos de segurança em cada
dispositivo e inconsistências entre eles.

## Arquivos

| Arquivo/pasta | O que é |
|---|---|
| `config_audit.py` | Script principal: coleta, extrai fatos, audita com IA, gera relatório. |
| `configs/` | Exemplos de config Cisco IOS pra testar sem precisar de equipamento real. |

## Como funciona

```
 configs (arquivo ou SSH)        extração de fatos          IA (Groq)
 ┌────────────────────┐        ┌────────────────────┐    ┌──────────────────┐
 │ show running-config │──────▶│ ntp, snmp, telnet,   │───▶│ audita cada       │
 │ ou RouterOS export  │        │ aaa, logging (regex) │    │ dispositivo       │
 └────────────────────┘        └──────────┬───────────┘    └────────┬──────────┘
                                            │                          │
                                            ▼                          ▼
                                  compara entre dispositivos   auditoria_rede.md
                                        (IA de novo)
```

1. **Coleta** — `load_local_configs` lê arquivos `<hostname>.txt` de uma
   pasta (modo simples, sem tocar na rede). `fetch_configs_via_ssh` usa
   `netmiko` pra logar em cada equipamento de um inventário YAML e puxar
   a config (`show running-config` no Cisco, `export` no RouterOS).

2. **Extração de fatos** (`extract_facts`, sem IA) — regex simples pra
   pegar servidores NTP, community SNMP, se telnet está habilitado, se
   tem `enable secret`, `aaa new-model`, `logging`. Serve de insumo pra
   comparar dispositivos entre si.

3. **Auditoria por dispositivo** (`audit_device_with_ai`) — manda a config
   inteira (truncada em 12.000 caracteres) pra IA, pedindo pra apontar
   riscos: senha em texto plano, telnet habilitado, SNMP community padrão
   (`public`/`private`), ausência de AAA/logging, etc. Resposta em JSON
   com severidade e recomendação por achado.

4. **Checagem de consistência** (`check_consistency_with_ai`) — quando
   há mais de um dispositivo, manda os fatos extraídos de todos juntos
   pra IA apontar inconsistências (ex: um com telnet habilitado enquanto
   os outros só SSH, NTP diferente em cada equipamento).

5. **Saída** — `auditoria_rede.md` com achados por dispositivo +
   inconsistências entre eles; resumo curto no Telegram se configurado.

## Configuração

```bash
pip install groq requests pyyaml
pip install netmiko   # só necessário se for usar --inventory (SSH)

export GROQ_API_KEY="sua_chave"             # console.groq.com/keys
export TELEGRAM_BOT_TOKEN="123456:ABC..."   # opcional
export TELEGRAM_CHAT_ID="987654321"         # opcional
```

## Uso

### Modo 1 — configs já exportadas (mais simples)

Coloque arquivos `.txt` na pasta `configs/` (já vêm 2 exemplos prontos:
`switch-core-01.txt` com telnet habilitado e senha fraca, e
`switch-acesso-02.txt` mais bem configurado, pra você ver a diferença
no relatório):

```bash
python config_audit.py --configs-dir ./configs
```

### Modo 2 — buscar via SSH direto dos equipamentos

Crie um `inventory.yaml`:

```yaml
- host: 10.0.0.1
  device_type: cisco_ios
  username: admin
  password: "SENHA"
- host: 10.0.0.2
  device_type: mikrotik_routeros
  username: admin
  password: "SENHA"
```

```bash
python config_audit.py --inventory inventory.yaml
```

## Aviso de segurança

O `inventory.yaml` guarda credenciais em texto plano — não comite esse
arquivo. Em produção, prefira variáveis de ambiente ou um cofre de
segredos (Vault, AWS Secrets Manager) em vez de senha direto no YAML.

## Status do projeto

Projeto de estudo. Próximos passos possíveis: suporte a mais fabricantes
(Juniper, Huawei), comparação histórica (diff de config entre execuções),
e integração com um inventário de CMDB em vez de YAML manual.
