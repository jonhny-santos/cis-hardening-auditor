\# CIS Hardening \& Benchmark Auditor



Utilitário desktop multiplataforma (\*\*Windows\*\* e \*\*Linux\*\*) desenvolvido em Python (`Tkinter`) para auditar configurações críticas de segurança mapeadas aos \*\*CIS Controls v8.1\*\* e \*\*CIS Benchmarks\*\*, aplicar remediações automatizadas, exibir guias passo a passo para intervenções manuais e gerar relatórios de conformidade.



\## Funcionalidades



\- \*\*Mapeamento Oficial CIS Controls v8.1:\*\* Controles categorizados por \*Safeguard\* e \*Implementation Groups\* (\*\*IG1\*\*, \*\*IG2\*\* e \*\*IG3\*\*) com cálculo dinâmico de \*\*Score de Conformidade (0–100%)\*\*.

\- \*\*Suporte Multiplataforma (Windows e Linux):\*\*

&#x20; - \*\*Windows:\*\* Auditoria e hardening via Windows PowerShell 5.1 (`netsh`, `auditpol`, `net accounts`, Registro do Windows e BitLocker).

&#x20; - \*\*Linux:\*\* Auditoria e hardening de kernel e serviços via `sysctl`, `ufw` e `/etc/ssh/sshd\_config`.

\- \*\*Remediação Guiada e Automática:\*\* Aplica correções em lote ou individualmente, e abre um guia passo a passo com comando copiável para controles que exigem intervenção manual (como ativação do BitLocker).

\- \*\*Rollback Seguro:\*\* Permite reverter alterações aplicadas em qualquer controle diretamente pela interface.

\- \*\*Exportação de Evidências:\*\* Gera relatórios estruturados em \*\*HTML\*\* e \*\*JSON\*\* prontos para auditorias internas e GRC.



\## Salvaguardas Auditadas



\### Windows

\- \*\*CIS 4.4 / 4.5 (IG1):\*\* Firewall do Windows ativo em todos os perfis (`Domain`, `Private`, `Public`).

\- \*\*CIS 4.8 (IG2):\*\* Protocolo legado SMBv1 desabilitado (prevenção contra ransomware/EternalBlue).

\- \*\*CIS 10.5 (IG2):\*\* Proteção LSA (`RunAsPPL`) habilitada contra dumping de credenciais no LSASS.

\- \*\*CIS 4.7 (IG1):\*\* Controle de Conta de Usuário (UAC) ativo.

\- \*\*CIS 2.7 (IG3):\*\* `ExecutionPolicy` do PowerShell restrita (`RemoteSigned`/`AllSigned`).

\- \*\*CIS 4.6 (IG1):\*\* Autenticação no Nível de Rede (NLA) exigida para conexões RDP.

\- \*\*CIS 4.3 (IG1):\*\* Política de bloqueio de conta contra força bruta (`<= 5` tentativas).

\- \*\*CIS 10.3 (IG1):\*\* Execução automática (`AutoPlay`) desabilitada em todas as unidades.

\- \*\*CIS 8.2 / 8.5 (IG1):\*\* Auditoria de eventos de Logon (sucesso e falha) habilitada.

\- \*\*CIS 3.6 (IG1):\*\* Criptografia de disco BitLocker ativa na unidade do sistema (`C:`).



\### Linux

\- \*\*CIS 4.4 / 4.5 (IG1):\*\* Firewall UFW ativo.

\- \*\*CIS 4.1 (IG1):\*\* IP Forwarding desabilitado (`net.ipv4.ip\_forward = 0`).

\- \*\*CIS 12.2 (IG2):\*\* Proteção TCP SYN Cookies (`tcp\_syncookies = 1`) e bloqueio de ICMP Redirects.

\- \*\*CIS 5.4 / 4.6 (IG1):\*\* Login direto como `root` via SSH desabilitado (`PermitRootLogin no`).

\- \*\*CIS 10.5 (IG3):\*\* ASLR completo habilitado (`kernel.randomize\_va\_space = 2`).



\## Como Executar



\### Windows

1\. Certifique-se de ter o \*\*Python 3.10+\*\* instalado no Windows 11 (ou baixe o executável `cis\_auditor.exe` na aba \*\*Releases\*\*).

2\. Abra o PowerShell ou Terminal como \*\*Administrador\*\* e execute:



```powershell

python cis\_auditor.py

```



\### Linux

1\. Certifique-se de ter o \*\*Python 3.10+\*\* e o `python3-tk` instalados.

2\. Abra o Terminal e execute com privilégios de administrador (`sudo`):



```bash

sudo -E python3 cis\_auditor.py

```



\## Autor



Desenvolvido por \*\*Jonhny Dias dos Santos\*\* — Especialista em Segurança da Informação.

