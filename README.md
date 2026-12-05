<div align="center">

# 🛡️ CIS Controls v8.1 & NIST CSF 2.0 Hardening Auditor

**Utilitário Multiplataforma (GUI & CLI) de Auditoria de Conformidade, Hardening Automatizado & GRC**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-0F172A?style=for-the-badge&logo=windows&logoColor=white)](#como-executar)
[![Frameworks](https://img.shields.io/badge/Compliance-CIS%20v8.1%20%7C%20NIST%20CSF%202.0-10B981?style=for-the-badge)](#salvaguardas-auditadas)
[![Release](https://img.shields.io/badge/Version-v2.0.0-3B82F6?style=for-the-badge)](../../releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

*Audite configurações críticas do sistema, aplique correções em lote com rollback seguro, detecte Configuration Drift via SHA-256 e exporte evidências em HTML, JSON e SARIF 2.1.0.*

[Funcionalidades](#-funcionalidades-v200) • [Salvaguardas Auditadas](#-salvaguardas-auditadas) • [Como Executar](#-como-executar) • [Modo CLI & SARIF](#-modo-cli--automação-headless) • [Autor](#-autor)

</div>

---

## 🎯 Visão Geral

O **CIS Controls v8.1 & NIST CSF 2.0 Hardening Auditor** é uma ferramenta portátil de *Security Configuration Assessment* (SCA) e *hardening* desenvolvida em Python (`Tkinter`) sem dependências externas obrigatórias. Ele traduz recomendações técnicas em verificações auditáveis diretamente no sistema operacional, calculando um **Score Ponderado** por criticidade e gerando relatórios prontos para auditorias internas, GRC e esteiras DevSecOps.

> [!NOTE]
> **Zero Dependências Externas:** Construído integralmente sobre a biblioteca padrão do Python (`subprocess`, `hashlib`, `json`, `re`, `argparse`, `tkinter`), facilitando a auditoria do código-fonte e a geração de binário único (`cis_auditor.exe`).

---

## 🚀 Funcionalidades (v2.0.0)

| Módulo | Descrição Técnica |
| :--- | :--- |
| **📂 Perfis Externos (`profiles/*.json`)** | Carrega regras dinamicamente a partir de arquivos JSON, permitindo criar e customizar políticas corporativas sem precisar recompilar o executável. |
| **📊 CIS v8.1 + NIST CSF 2.0** | Classifica salvaguardas por *Implementation Groups* (**IG1**, **IG2**, **IG3**) e funções do **NIST CSF 2.0** (*Protect*, *Detect*), com **Score Ponderado** (`Crítica = 3`, `Alta = 2`, `Média = 1`). |
| **📌 Configuration Drift (SHA-256)** | Salva o *snapshot* do estado aprovado em `baseline.json` assinado com hash **SHA-256** e alerta visualmente caso qualquer controle sofra alteração indevida. |
| **⚖️ Gestão de Exceções GRC** | Registra aceitação formal de risco (`exceptions.json`) com justificativa técnica e data de validade, removendo penalidades falsas e documentando no relatório. |
| **🛠️ Remediação & Rollback** | Correção automática com um clique, guia passo a passo com comando copiável para ajustes manuais (como BitLocker) e reversão segura (*Rollback*). |
| **⚡ Modo CLI & SARIF 2.1.0** | Execução silenciosa (*Headless*) via terminal para CI/CD, Ansible ou agendadores, exportando relatórios em **HTML**, **JSON** e **SARIF 2.1.0**. |

---

## 🔒 Salvaguardas Auditadas

### 🪟 Windows 11 / Server

| Safeguard | IG | NIST CSF 2.0 | Requisito Técnico Auditado |
| :--- | :---: | :---: | :--- |
| **CIS 4.4 / 4.5** | `IG1` | `PR.IR` | Firewall do Windows ativo em todos os perfis (`Domain`, `Private`, `Public`) |
| **CIS 4.8** | `IG2` | `PR.PS` | Protocolo legado **SMBv1** desabilitado (prevenção contra ransomware/EternalBlue) |
| **CIS 10.5** | `IG2` | `PR.PS` | Proteção LSA (`RunAsPPL`) habilitada contra dumping de credenciais no LSASS |
| **CIS 4.7** | `IG1` | `PR.AA` | Controle de Conta de Usuário (**UAC**) ativo |
| **CIS 2.7** | `IG3` | `PR.PS` | `ExecutionPolicy` do PowerShell restrita (`RemoteSigned` / `AllSigned`) |
| **CIS 4.6** | `IG1` | `PR.AA` | Autenticação no Nível de Rede (**NLA**) exigida para conexões RDP |
| **CIS 4.3** | `IG1` | `PR.AA` | Política de bloqueio de conta contra força bruta (`<= 5` tentativas) |
| **CIS 10.3** | `IG1` | `PR.PS` | Execução automática (**AutoPlay**) desabilitada em todas as unidades |
| **CIS 8.2 / 8.5** | `IG1` | `DE.CM` | Auditoria de eventos de **Logon** (sucesso e falha) habilitada |
| **CIS 3.6** | `IG1` | `PR.DS` | Criptografia de disco **BitLocker** ativa na unidade do sistema (`C:`) |

### 🐧 Linux (Ubuntu / Debian / RHEL)

| Safeguard | IG | NIST CSF 2.0 | Requisito Técnico Auditado |
| :--- | :---: | :---: | :--- |
| **CIS 4.4 / 4.5** | `IG1` | `PR.IR` | Firewall **UFW** ativo |
| **CIS 4.1** | `IG1` | `PR.IR` | IP Forwarding desabilitado (`net.ipv4.ip_forward = 0`) |
| **CIS 12.2** | `IG2` | `PR.IR` | Proteção **TCP SYN Cookies** (`tcp_syncookies = 1`) e bloqueio de ICMP Redirects |
| **CIS 5.4 / 4.6** | `IG1` | `PR.AA` | Login direto como `root` via SSH desabilitado (`PermitRootLogin no`) |
| **CIS 10.5** | `IG3` | `PR.PS` | **ASLR** completo habilitado (`kernel.randomize_va_space = 2`) |

---

## 💻 Como Executar

> [!IMPORTANT]
> Execute a ferramenta com privilégios elevados (**Administrador** no Windows ou **`sudo`** no Linux) para permitir a leitura completa das chaves de registro/kernel e a aplicação das remediações.

### 🪟 Windows

1. Certifique-se de ter o **Python 3.10+** instalado no Windows 11 (ou baixe o executável `cis_auditor.exe` na aba **[Releases](../../releases)**).
2. Abra o **PowerShell** ou **Terminal** como **Administrador** e execute:

```powershell
python cis_auditor.py
```

### 🐧 Linux

1. Certifique-se de ter o **Python 3.10+** e o pacote `python3-tk` instalados:

```bash
sudo apt update && sudo apt install -y python3-tk
```

2. Abra o Terminal e execute com `sudo -E` para preservar a sessão gráfica:

```bash
sudo -E python3 cis_auditor.py
```

---

## ⚡ Modo CLI / Automação (Headless)

Ideal para rodar em pipelines **CI/CD**, playbooks **Ansible**, scripts remotos ou gerar relatórios **SARIF 2.1.0** (compatíveis com GitHub Security e DefectDojo) e **JSON** sem abrir a interface gráfica:

```powershell
python cis_auditor.py --audit --ig IG1 --sarif relatorio.sarif --json relatorio.json
```

---

## 👨‍💻 Autor

Desenvolvido por **Jonhny Dias dos Santos** — Especialista em Segurança da Informação.

[![GitHub](https://img.shields.io/badge/GitHub-jonhny--santos-181717?style=flat-square&logo=github)](https://github.com/jonhny-santos)