# CIS Controls v8.1 & NIST CSF 2.0 Hardening Auditor

Utilitário desktop e CLI multiplataforma (**Windows** e **Linux**) desenvolvido em Python (`Tkinter`) para auditar configurações críticas de segurança mapeadas aos **CIS Controls v8.1**, **CIS Benchmarks** e **NIST CSF 2.0**, aplicar remediações automatizadas, detectar desvios de configuração (*Configuration Drift*) e gerar evidências de conformidade.

## Funcionalidades (v2.0.0)

- **Motor de Perfis Externos (`profiles/*.json`):** Carrega regras dinamicamente a partir de arquivos JSON, permitindo criar e customizar políticas corporativas sem recompilar o executável.
- **Mapeamento CIS Controls v8.1 + NIST CSF 2.0:** Salvaguardas classificadas por *Implementation Groups* (**IG1**, **IG2**, **IG3**) e funções do **NIST CSF 2.0** (*Protect*, *Detect*), com **Score Ponderado** por criticidade (**Crítica = 3**, **Alta = 2**, **Média = 1**).
- **Detecção de Configuration Drift (SHA-256):** Salva o *snapshot* do estado aprovado em `baseline.json` assinado com SHA-256 e alerta visualmente caso qualquer controle sofra alteração indevida.
- **Gestão de Exceções GRC (`exceptions.json`):** Permite registrar aceitação formal de risco com justificativa técnica e data de validade, documentando no relatório final.
- **Remediação Guiada & Rollback:** Correção automática com um clique, guia passo a passo com comando copiável para ajustes manuais (como BitLocker) e reversão segura (*Rollback*).
- **Modo CLI (*Headless*) & Exportação Multi-formato:** Execução silenciosa via terminal para integração com CI/CD, Ansible ou agendadores, exportando relatórios em **HTML**, **JSON** e **SARIF 2.1.0**.

## Salvaguardas Auditadas

### Windows
- **CIS 4.4 / 4.5 (IG1 | NIST PR.IR):** Firewall do Windows ativo em todos os perfis (`Domain`, `Private`, `Public`).
- **CIS 4.8 (IG2 | NIST PR.PS):** Protocolo legado SMBv1 desabilitado (prevenção contra ransomware/EternalBlue).
- **CIS 10.5 (IG2 | NIST PR.PS):** Proteção LSA (`RunAsPPL`) habilitada contra dumping de credenciais no LSASS.
- **CIS 4.7 (IG1 | NIST PR.AA):** Controle de Conta de Usuário (UAC) ativo.
- **CIS 2.7 (IG3 | NIST PR.PS):** `ExecutionPolicy` do PowerShell restrita (`RemoteSigned`/`AllSigned`).
- **CIS 4.6 (IG1 | NIST PR.AA):** Autenticação no Nível de Rede (NLA) exigida para conexões RDP.
- **CIS 4.3 (IG1 | NIST PR.AA):** Política de bloqueio de conta contra força bruta (`<= 5` tentativas).
- **CIS 10.3 (IG1 | NIST PR.PS):** Execução automática (`AutoPlay`) desabilitada em todas as unidades.
- **CIS 8.2 / 8.5 (IG1 | NIST DE.CM):** Auditoria de eventos de Logon (sucesso e falha) habilitada.
- **CIS 3.6 (IG1 | NIST PR.DS):** Criptografia de disco BitLocker ativa na unidade do sistema (`C:`).

### Linux
- **CIS 4.4 / 4.5 (IG1 | NIST PR.IR):** Firewall UFW ativo.
- **CIS 4.1 (IG1 | NIST PR.IR):** IP Forwarding desabilitado (`net.ipv4.ip_forward = 0`).
- **CIS 12.2 (IG2 | NIST PR.IR):** Proteção TCP SYN Cookies (`tcp_syncookies = 1`) e bloqueio de ICMP Redirects.
- **CIS 5.4 / 4.6 (IG1 | NIST PR.AA):** Login direto como `root` via SSH desabilitado (`PermitRootLogin no`).
- **CIS 10.5 (IG3 | NIST PR.PS):** ASLR completo habilitado (`kernel.randomize_va_space = 2`).

## Como Executar

### Windows
1. Certifique-se de ter o **Python 3.10+** instalado no Windows 11 (ou baixe o executável `cis_auditor.exe` na aba **Releases**).
2. Abra o PowerShell ou Terminal como **Administrador** e execute:

```powershell
python cis_auditor.py
```

### Linux
1. Certifique-se de ter o **Python 3.10+** e o `python3-tk` instalados.
2. Abra o Terminal e execute com privilégios de administrador (`sudo`):

```bash
sudo -E python3 cis_auditor.py
```

### Modo CLI / Automação (Headless)
Para rodar em pipelines CI/CD, scripts remotos ou gerar relatórios **SARIF 2.1.0** e **JSON** sem abrir a janela gráfica:

```powershell
python cis_auditor.py --audit --ig IG1 --sarif relatorio.sarif --json relatorio.json
```

## Autor

Desenvolvido por **Jonhny Dias dos Santos** — Especialista em Segurança da Informação.