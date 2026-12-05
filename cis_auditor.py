import datetime
import json
import os
import platform
import re
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

SISTEMA = platform.system()


def caminho_recurso(relativo):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, relativo)


def executar_comando(cmd):
    kwargs = {"capture_output": True, "text": True, "encoding": "utf-8", "errors": "ignore"}
    if SISTEMA == "Windows":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return subprocess.run(cmd, **kwargs)


def run_ps(script):
    res = executar_comando(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
    return res.returncode, res.stdout.strip(), res.stderr.strip()


# ==============================================================================
# CONTROLES DE AUDITORIA, HARDENING, GUIA MANUAL E ROLLBACK - WINDOWS
# ==============================================================================
def controles_windows():
    return [
        {
            "id": "CIS 4.4 / 4.5",
            "ig": "IG1",
            "controle_v8": "04. Configuração Segura",
            "titulo": "Firewall do Windows ativo em todos os perfis",
            "severidade": "Alta",
            "auto_fix": True,
            "guia_manual": (
                "1. Abra o PowerShell como Administrador.\n"
                "2. Execute o comando abaixo para ativar todos os perfis de rede:\n\n"
                "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True\n\n"
                "3. Alternativamente, acesse Painel de Controle > Firewall do Windows Defender > Ativar ou desativar o Firewall."
            ),
            "auditar": lambda: (
                "False" not in run_ps("(Get-NetFirewallProfile).Enabled")[1],
                "Todos os perfis (Domain, Private, Public) estão ativos."
                if "False" not in run_ps("(Get-NetFirewallProfile).Enabled")[1]
                else "Um ou mais perfis do Windows Firewall estão desativados.",
            ),
            "corrigir": lambda: run_ps("Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"),
            "rollback": lambda: run_ps("Set-NetFirewallProfile -Profile Public -Enabled False"),
        },
        {
            "id": "CIS 4.8",
            "ig": "IG2",
            "controle_v8": "04. Configuração Segura",
            "titulo": "Protocolo legado SMBv1 desabilitado (Prevenção Ransomware)",
            "severidade": "Crítica",
            "auto_fix": True,
            "guia_manual": (
                "1. Abra o PowerShell como Administrador.\n"
                "2. Execute o comando abaixo para desativar o protocolo SMBv1:\n\n"
                "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\n\n"
                "3. Reinicie o computador se o recurso legado estiver em uso."
            ),
            "auditar": lambda: (
                "False" in run_ps("(Get-SmbServerConfiguration).EnableSMB1Protocol")[1],
                "SMBv1 está desabilitado."
                if "False" in run_ps("(Get-SmbServerConfiguration).EnableSMB1Protocol")[1]
                else "SMBv1 está habilitado (vulnerável a exploits como EternalBlue).",
            ),
            "corrigir": lambda: run_ps("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"),
            "rollback": lambda: run_ps("Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force"),
        },
        {
            "id": "CIS 10.5",
            "ig": "IG2",
            "controle_v8": "10. Defesas contra Malware",
            "titulo": "Proteção LSA (RunAsPPL) contra dumping de credenciais",
            "severidade": "Alta",
            "auto_fix": True,
            "guia_manual": (
                "1. Abra o PowerShell como Administrador.\n"
                "2. Execute o comando abaixo para proteger o processo LSASS na memória:\n\n"
                "New-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name 'RunAsPPL' -Value 1 -PropertyType DWord -Force\n\n"
                "3. Reinicie o sistema para aplicar a proteção em nível de kernel."
            ),
            "auditar": lambda: (
                run_ps("(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL")[1] in ("1", "2"),
                "LSASS protegido como Protected Process Light (RunAsPPL)."
                if run_ps("(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL")[1] in ("1", "2")
                else "LSASS sem proteção PPL contra dumping de credenciais.",
            ),
            "corrigir": lambda: run_ps(
                "New-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name 'RunAsPPL' -Value 1 -PropertyType DWord -Force"
            ),
            "rollback": lambda: run_ps(
                "Remove-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name 'RunAsPPL' -ErrorAction SilentlyContinue"
            ),
        },
        {
            "id": "CIS 4.7",
            "ig": "IG1",
            "controle_v8": "04. Configuração Segura",
            "titulo": "UAC (Controle de Conta de Usuário) habilitado",
            "severidade": "Alta",
            "auto_fix": True,
            "guia_manual": (
                "1. Abra o PowerShell como Administrador.\n"
                "2. Execute o comando abaixo:\n\n"
                "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1\n\n"
                "3. Reinicie o Windows para efetivar a elevação UAC."
            ),
            "auditar": lambda: (
                run_ps("(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA).EnableLUA")[1] == "1",
                "UAC ativo (EnableLUA = 1)."
                if run_ps("(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA).EnableLUA")[1] == "1"
                else "UAC desativado no sistema.",
            ),
            "corrigir": lambda: run_ps(
                "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1"
            ),
            "rollback": lambda: (1, "", "Por segurança do Windows 11, a desativação do UAC exige alteração manual."),
        },
        {
            "id": "CIS 2.7",
            "ig": "IG3",
            "controle_v8": "02. Controle de Software",
            "titulo": "PowerShell ExecutionPolicy restrita (RemoteSigned/AllSigned)",
            "severidade": "Média",
            "auto_fix": True,
            "guia_manual": (
                "1. Abra o Terminal ou PowerShell como Administrador.\n"
                "2. Execute via Windows PowerShell 5.1 (evita bloqueio de arquivo do PowerShell 7 MSIX):\n\n"
                "powershell.exe -NoProfile -Command \"Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force\"\n\n"
                "3. Para validar, rode: powershell.exe -NoProfile -Command \"Get-ExecutionPolicy -List\""
            ),
            "auditar": lambda: (
                run_ps("Get-ExecutionPolicy -Scope LocalMachine")[1] in ("RemoteSigned", "AllSigned", "Restricted"),
                f"Política atual: {run_ps('Get-ExecutionPolicy -Scope LocalMachine')[1]}.",
            ),
            "corrigir": lambda: run_ps("Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force"),
            "rollback": lambda: run_ps("Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope LocalMachine -Force"),
        },
        {
            "id": "CIS 4.6",
            "ig": "IG1",
            "controle_v8": "04. Configuração Segura",
            "titulo": "Autenticação no Nível de Rede (NLA) exigida no RDP",
            "severidade": "Alta",
            "auto_fix": True,
            "guia_manual": (
                "1. Abra o PowerShell como Administrador.\n"
                "2. Execute o comando abaixo para exigir NLA na Área de Trabalho Remota:\n\n"
                "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 1"
            ),
            "auditar": lambda: (
                run_ps("(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication")[1] == "1",
                "NLA ativo para sessões RDP."
                if run_ps("(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication")[1] == "1"
                else "NLA desativado (sessões RDP aceitam conexões pré-autenticação).",
            ),
            "corrigir": lambda: run_ps(
                "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 1"
            ),
            "rollback": lambda: run_ps(
                "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 0"
            ),
        },
        {
            "id": "CIS 4.3",
            "ig": "IG1",
            "controle_v8": "04. Configuração Segura",
            "titulo": "Bloqueio de conta contra força bruta (<= 5 tentativas)",
            "severidade": "Alta",
            "auto_fix": True,
            "guia_manual": (
                "1. Abra o PowerShell ou Prompt de Comando como Administrador.\n"
                "2. Execute o comando abaixo para bloquear contas após 5 tentativas inválidas por 15 minutos:\n\n"
                "net accounts /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15"
            ),
            "auditar": lambda: (
                any(int(x) in range(1, 6) for x in re.findall(r"\d+", run_ps("net accounts | Select-String 'Limite de bloqueio|Lockout threshold'")[1])),
                run_ps("net accounts | Select-String 'Limite de bloqueio|Lockout threshold'")[1] or "Política não configurada.",
            ),
            "corrigir": lambda: run_ps("net accounts /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15"),
            "rollback": lambda: run_ps("net accounts /lockoutthreshold:0"),
        },
        {
            "id": "CIS 10.3",
            "ig": "IG1",
            "controle_v8": "10. Defesas contra Malware",
            "titulo": "AutoPlay / Execução Automática desabilitada",
            "severidade": "Média",
            "auto_fix": True,
            "guia_manual": (
                "1. Abra o PowerShell como Administrador.\n"
                "2. Execute os comandos abaixo para desabilitar a execução automática em todas as mídias:\n\n"
                "New-Item -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Force | Out-Null\n"
                "New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name 'NoDriveTypeAutoRun' -Value 255 -PropertyType DWord -Force"
            ),
            "auditar": lambda: (
                run_ps("(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name NoDriveTypeAutoRun -ErrorAction SilentlyContinue).NoDriveTypeAutoRun")[1] == "255",
                "AutoPlay bloqueado em todas as unidades (0xFF)."
                if run_ps("(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name NoDriveTypeAutoRun -ErrorAction SilentlyContinue).NoDriveTypeAutoRun")[1] == "255"
                else "AutoPlay permitido para mídias externas/USB.",
            ),
            "corrigir": lambda: run_ps(
                "New-Item -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Force | Out-Null; "
                "New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name 'NoDriveTypeAutoRun' -Value 255 -PropertyType DWord -Force"
            ),
            "rollback": lambda: run_ps(
                "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name 'NoDriveTypeAutoRun' -ErrorAction SilentlyContinue"
            ),
        },
        {
            "id": "CIS 8.2 / 8.5",
            "ig": "IG1",
            "controle_v8": "08. Gestão de Logs",
            "titulo": "Auditoria de eventos de Logon (Sucesso e Falha) ativa",
            "severidade": "Média",
            "auto_fix": True,
            "guia_manual": (
                "1. Abra o PowerShell como Administrador.\n"
                "2. Execute o comando abaixo para registrar tentativas de logon bem-sucedidas e falhas:\n\n"
                "auditpol /set /subcategory:'Logon' /success:enable /failure:enable"
            ),
            "auditar": lambda: (
                ("Success" in run_ps("auditpol /get /subcategory:'Logon'")[1] and "Failure" in run_ps("auditpol /get /subcategory:'Logon'")[1])
                or ("Êxito" in run_ps("auditpol /get /subcategory:'Logon'")[1] and "Falha" in run_ps("auditpol /get /subcategory:'Logon'")[1]),
                "Auditoria de Logon (Sucesso e Falha) habilitada."
                if (("Success" in run_ps("auditpol /get /subcategory:'Logon'")[1] and "Failure" in run_ps("auditpol /get /subcategory:'Logon'")[1])
                    or ("Êxito" in run_ps("auditpol /get /subcategory:'Logon'")[1] and "Falha" in run_ps("auditpol /get /subcategory:'Logon'")[1]))
                else "Falhas de logon não estão sendo registradas completamente.",
            ),
            "corrigir": lambda: run_ps("auditpol /set /subcategory:'Logon' /success:enable /failure:enable"),
            "rollback": lambda: run_ps("auditpol /set /subcategory:'Logon' /success:enable /failure:disable"),
        },
        {
            "id": "CIS 3.6",
            "ig": "IG1",
            "controle_v8": "03. Proteção de Dados",
            "titulo": "Criptografia BitLocker ativa na unidade do sistema (C:)",
            "severidade": "Alta",
            "auto_fix": False,
            "guia_manual": (
                "Este controle exige intervenção manual para backup seguro da chave de recuperação:\n\n"
                "1. Pressione Win + R, digite: control /name Microsoft.BitLockerDriveEncryption e pressione Enter.\n"
                "   (Se estiver no Windows 11 Home, abra Configurações > Privacidade e segurança > Criptografia de dispositivo).\n"
                "2. Na unidade do sistema (C:), clique em 'Ligar BitLocker'.\n"
                "3. Salve a chave de recuperação de 48 dígitos na sua Conta Microsoft ou em um pendrive externo.\n"
                "4. Escolha 'Criptografar apenas o espaço em disco usado' e 'Novo modo de criptografia'.\n"
                "5. Marque 'Executar verificação do sistema BitLocker' e reinicie o computador."
            ),
            "auditar": lambda: (
                "On" in run_ps("(Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue).ProtectionStatus")[1],
                "Volume C: protegido com BitLocker."
                if "On" in run_ps("(Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue).ProtectionStatus")[1]
                else "BitLocker inativo (clique duas vezes aqui para ver o passo a passo de ativação).",
            ),
            "corrigir": lambda: (1, "", "Este controle exige intervenção manual. Clique duas vezes na linha para seguir o guia passo a passo."),
            "rollback": lambda: (1, "", "Gerencie a suspensão do BitLocker pelo Painel de Controle."),
        },
    ]


# ==============================================================================
# CONTROLES DE AUDITORIA, HARDENING, GUIA MANUAL E ROLLBACK - LINUX
# ==============================================================================
def controles_linux():
    def ler_sysctl(chave):
        return executar_comando(["sysctl", "-n", chave]).stdout.strip()

    def auditar_ssh_root():
        cfg = "/etc/ssh/sshd_config"
        if not os.path.exists(cfg):
            return True, "Servidor OpenSSH não instalado (superfície reduzida)."
        with open(cfg, "r", encoding="utf-8", errors="ignore") as f:
            conteudo = f.read()
        ativo = bool(re.search(r"^\s*PermitRootLogin\s+no\b", conteudo, re.MULTILINE))
        return ativo, "PermitRootLogin no configurado." if ativo else "Root login via SSH permitido ou não restringido."

    def set_ssh_root(valor):
        cfg = "/etc/ssh/sshd_config"
        if not os.path.exists(cfg):
            return 0, "", ""
        with open(cfg, "r", encoding="utf-8", errors="ignore") as f:
            conteudo = f.read()
        if re.search(r"^\s*#?\s*PermitRootLogin\b.*", conteudo, re.MULTILINE):
            novo = re.sub(r"^\s*#?\s*PermitRootLogin\b.*", f"PermitRootLogin {valor}", conteudo, flags=re.MULTILINE)
        else:
            novo = conteudo + f"\nPermitRootLogin {valor}\n"
        with open(cfg, "w", encoding="utf-8") as f:
            f.write(novo)
        res = executar_comando(["systemctl", "restart", "ssh"])
        return res.returncode, res.stdout, res.stderr

    return [
        {
            "id": "CIS 4.4 / 4.5",
            "ig": "IG1",
            "controle_v8": "04. Configuração Segura",
            "titulo": "Firewall UFW ativo",
            "severidade": "Alta",
            "auto_fix": True,
            "guia_manual": "1. Abra o terminal como root ou use sudo.\n2. Execute: sudo ufw --force enable\n3. Verifique com: sudo ufw status verbose",
            "auditar": lambda: (
                "Status: active" in executar_comando(["ufw", "status"]).stdout,
                "UFW ativo e filtrando tráfego." if "Status: active" in executar_comando(["ufw", "status"]).stdout else "UFW inativo.",
            ),
            "corrigir": lambda: (executar_comando(["ufw", "--force", "enable"]).returncode, "", ""),
            "rollback": lambda: (executar_comando(["ufw", "disable"]).returncode, "", ""),
        },
        {
            "id": "CIS 4.1",
            "ig": "IG1",
            "controle_v8": "04. Configuração Segura",
            "titulo": "IP Forwarding desabilitado (net.ipv4.ip_forward = 0)",
            "severidade": "Média",
            "auto_fix": True,
            "guia_manual": "1. Execute no terminal:\nsudo sysctl -w net.ipv4.ip_forward=0\n2. Para persistir no boot, adicione net.ipv4.ip_forward=0 em /etc/sysctl.conf.",
            "auditar": lambda: (ler_sysctl("net.ipv4.ip_forward") == "0", f"Valor atual: {ler_sysctl('net.ipv4.ip_forward')}"),
            "corrigir": lambda: (executar_comando(["sysctl", "-w", "net.ipv4.ip_forward=0"]).returncode, "", ""),
            "rollback": lambda: (executar_comando(["sysctl", "-w", "net.ipv4.ip_forward=1"]).returncode, "", ""),
        },
        {
            "id": "CIS 12.2",
            "ig": "IG2",
            "controle_v8": "12. Infraestrutura de Rede",
            "titulo": "Proteção TCP SYN Cookies habilitada",
            "severidade": "Alta",
            "auto_fix": True,
            "guia_manual": "1. Execute no terminal:\nsudo sysctl -w net.ipv4.tcp_syncookies=1",
            "auditar": lambda: (ler_sysctl("net.ipv4.tcp_syncookies") == "1", f"Valor atual: {ler_sysctl('net.ipv4.tcp_syncookies')}"),
            "corrigir": lambda: (executar_comando(["sysctl", "-w", "net.ipv4.tcp_syncookies=1"]).returncode, "", ""),
            "rollback": lambda: (executar_comando(["sysctl", "-w", "net.ipv4.tcp_syncookies=0"]).returncode, "", ""),
        },
        {
            "id": "CIS 12.2",
            "ig": "IG2",
            "controle_v8": "12. Infraestrutura de Rede",
            "titulo": "ICMP Redirects ignorados (Prevenção MITM)",
            "severidade": "Média",
            "auto_fix": True,
            "guia_manual": "1. Execute no terminal:\nsudo sysctl -w net.ipv4.conf.all.accept_redirects=0",
            "auditar": lambda: (ler_sysctl("net.ipv4.conf.all.accept_redirects") == "0", f"Valor atual: {ler_sysctl('net.ipv4.conf.all.accept_redirects')}"),
            "corrigir": lambda: (executar_comando(["sysctl", "-w", "net.ipv4.conf.all.accept_redirects=0"]).returncode, "", ""),
            "rollback": lambda: (executar_comando(["sysctl", "-w", "net.ipv4.conf.all.accept_redirects=1"]).returncode, "", ""),
        },
        {
            "id": "CIS 5.4 / 4.6",
            "ig": "IG1",
            "controle_v8": "05. Gestão de Contas",
            "titulo": "Login direto como root via SSH desabilitado",
            "severidade": "Crítica",
            "auto_fix": True,
            "guia_manual": "1. Edite /etc/ssh/sshd_config e defina: PermitRootLogin no\n2. Reinicie o serviço: sudo systemctl restart ssh",
            "auditar": auditar_ssh_root,
            "corrigir": lambda: set_ssh_root("no"),
            "rollback": lambda: set_ssh_root("prohibit-password"),
        },
        {
            "id": "CIS 10.5",
            "ig": "IG3",
            "controle_v8": "10. Defesas contra Malware",
            "titulo": "ASLR completo habilitado (kernel.randomize_va_space = 2)",
            "severidade": "Alta",
            "auto_fix": True,
            "guia_manual": "1. Execute no terminal:\nsudo sysctl -w kernel.randomize_va_space=2",
            "auditar": lambda: (ler_sysctl("kernel.randomize_va_space") == "2", f"Valor atual: {ler_sysctl('kernel.randomize_va_space')}"),
            "corrigir": lambda: (executar_comando(["sysctl", "-w", "kernel.randomize_va_space=2"]).returncode, "", ""),
            "rollback": lambda: (executar_comando(["sysctl", "-w", "kernel.randomize_va_space=0"]).returncode, "", ""),
        },
    ]


# ==============================================================================
# INTERFACE GRÁFICA (TKINTER)
# ==============================================================================
class CISHardeningApp:
    def __init__(self, root):
        self.root = root
        self.root.title("CIS Controls v8.1 & Hardening Auditor")
        self.root.geometry("1080x660")
        self.root.minsize(980, 580)

        ico_path = caminho_recurso("shield.ico")
        if SISTEMA == "Windows" and os.path.exists(ico_path):
            self.root.iconbitmap(ico_path)

        self.todos_controles = controles_windows() if SISTEMA == "Windows" else controles_linux()
        self.resultados = []

        # Cabeçalho
        header = tk.Frame(root, bg="#111827", pady=14, padx=18)
        header.pack(fill=tk.X)

        tk.Label(
            header,
            text="CIS Controls v8.1 & Benchmark Auditor",
            font=("Segoe UI", 16, "bold"),
            fg="#F9FAFB",
            bg="#111827",
        ).pack(side=tk.LEFT)

        self.lbl_score = tk.Label(
            header,
            text="Score CIS: --%",
            font=("Segoe UI", 14, "bold"),
            fg="#38BDF8",
            bg="#111827",
        )
        self.lbl_score.pack(side=tk.RIGHT)

        # Barra de ações e filtro IG
        toolbar = tk.Frame(root, pady=10, padx=16)
        toolbar.pack(fill=tk.X)

        tk.Label(toolbar, text="Nível IG:", font=("Segoe UI", 10, "bold")).pack(side=tk.LEFT, padx=(0, 4))
        self.combo_ig = ttk.Combobox(
            toolbar,
            values=["Todos (IG1-IG3)", "IG1 (Higiene Básica)", "IG2 (Intermediário)", "IG3 (Avançado)"],
            state="readonly",
            width=20,
        )
        self.combo_ig.set("Todos (IG1-IG3)")
        self.combo_ig.pack(side=tk.LEFT, padx=(0, 8))
        self.combo_ig.bind("<<ComboboxSelected>>", lambda e: self.iniciar_auditoria())

        tk.Button(
            toolbar, text="🔍 Auditar", font=("Segoe UI", 10, "bold"), width=11, command=self.iniciar_auditoria
        ).pack(side=tk.LEFT, padx=3)

        tk.Button(
            toolbar,
            text="🛡️ Aplicar Hardening",
            font=("Segoe UI", 10, "bold"),
            width=18,
            command=self.aplicar_hardening,
        ).pack(side=tk.LEFT, padx=3)

        tk.Button(
            toolbar,
            text="📖 Como Corrigir",
            font=("Segoe UI", 10, "bold"),
            width=15,
            command=self.abrir_guia_selecionado,
        ).pack(side=tk.LEFT, padx=3)

        tk.Button(
            toolbar,
            text="↩️ Rollback",
            font=("Segoe UI", 10),
            width=12,
            command=self.executar_rollback_selecionado,
        ).pack(side=tk.LEFT, padx=3)

        tk.Button(
            toolbar, text="📄 Exportar", font=("Segoe UI", 10), width=12, command=self.exportar_relatorio
        ).pack(side=tk.RIGHT)

        # Tabela de controles
        frame_tree = tk.Frame(root, padx=16, pady=4)
        frame_tree.pack(fill=tk.BOTH, expand=True)

        colunas = ("id", "ig", "controle_v8", "titulo", "severidade", "status", "detalhe")
        self.tree = ttk.Treeview(frame_tree, columns=colunas, show="headings", height=18)

        self.tree.heading("id", text="Safeguard")
        self.tree.heading("ig", text="Grupo IG")
        self.tree.heading("controle_v8", text="Controle CIS v8.1")
        self.tree.heading("titulo", text="Requisito Técnico")
        self.tree.heading("severidade", text="Severidade")
        self.tree.heading("status", text="Status")
        self.tree.heading("detalhe", text="Diagnóstico (Clique 2x para detalhes/correção)")

        self.tree.column("id", width=85, anchor=tk.CENTER)
        self.tree.column("ig", width=65, anchor=tk.CENTER)
        self.tree.column("controle_v8", width=155)
        self.tree.column("titulo", width=275)
        self.tree.column("severidade", width=75, anchor=tk.CENTER)
        self.tree.column("status", width=105, anchor=tk.CENTER)
        self.tree.column("detalhe", width=265)

        self.tree.tag_configure("PASS", background="#ECFDF5", foreground="#065F46")
        self.tree.tag_configure("FAIL", background="#FEF2F2", foreground="#991B1B")

        # Abre o guia interativo ao clicar duas vezes em qualquer linha
        self.tree.bind("<Double-1>", lambda e: self.abrir_guia_selecionado())

        scroll_y = ttk.Scrollbar(frame_tree, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll_y.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll_y.pack(side=tk.RIGHT, fill=tk.Y)

        # Rodapé
        footer = tk.Frame(root, pady=8, padx=16)
        footer.pack(fill=tk.X)
        self.lbl_status = tk.Label(
            footer,
            text=f"SO Detectado: {SISTEMA} ({platform.release()}) | Pronto para auditoria.",
            font=("Segoe UI", 9),
        )
        self.lbl_status.pack(side=tk.LEFT)
        tk.Label(footer, text="© 2026 Jonhny Santos | CIS Controls v8.1", font=("Segoe UI", 9)).pack(side=tk.RIGHT)

        self.iniciar_auditoria()

    def obter_controles_filtrados(self):
        filtro = self.combo_ig.get()
        if filtro.startswith("IG1"):
            return [c for c in self.todos_controles if c["ig"] == "IG1"]
        elif filtro.startswith("IG2"):
            return [c for c in self.todos_controles if c["ig"] in ("IG1", "IG2")]
        elif filtro.startswith("IG3"):
            return [c for c in self.todos_controles if c["ig"] in ("IG1", "IG2", "IG3")]
        return self.todos_controles

    def iniciar_auditoria(self):
        self.lbl_status.config(text="Executando verificações CIS Controls v8.1...")
        for item in self.tree.get_children():
            self.tree.delete(item)
        controles_alvo = self.obter_controles_filtrados()
        threading.Thread(target=self.executar_auditoria, args=(controles_alvo,), daemon=True).start()

    def executar_auditoria(self, controles_alvo):
        resultados_temp = []
        aprovados = 0

        for ctrl in controles_alvo:
            try:
                ok, detalhe = ctrl["auditar"]()
            except Exception as e:
                ok, detalhe = False, f"Erro ao auditar: {e}"

            if ok:
                aprovados += 1
            status_txt = "CONFORME" if ok else "NÃO CONFORME"
            tag = "PASS" if ok else "FAIL"

            resultados_temp.append(
                {
                    "id": ctrl["id"],
                    "ig": ctrl["ig"],
                    "controle_v8": ctrl["controle_v8"],
                    "titulo": ctrl["titulo"],
                    "severidade": ctrl["severidade"],
                    "conforme": ok,
                    "status": status_txt,
                    "detalhe": detalhe,
                    "tag": tag,
                }
            )

        total = len(controles_alvo)
        score = round((aprovados / total) * 100) if total else 0

        self.root.after(0, lambda: self.atualizar_interface(resultados_temp, score, aprovados, total))

    def atualizar_interface(self, resultados, score, aprovados, total):
        self.resultados = resultados
        for r in resultados:
            self.tree.insert(
                "",
                tk.END,
                values=(r["id"], r["ig"], r["controle_v8"], r["titulo"], r["severidade"], r["status"], r["detalhe"]),
                tags=(r["tag"],),
            )

        cor_score = "#10B981" if score >= 80 else ("#F59E0B" if score >= 50 else "#EF4444")
        self.lbl_score.config(text=f"Score CIS: {score}%", fg=cor_score)
        self.lbl_status.config(
            text=f"SO: {SISTEMA} | Filtro: {self.combo_ig.get()} | {aprovados}/{total} conformes | Dica: clique 2x em um item para ver como corrigir."
        )

    def abrir_guia_selecionado(self):
        selecionados = self.tree.selection()
        if not selecionados:
            messagebox.showinfo("Selecione um Item", "Clique em uma linha da tabela para ver o guia de remediação.")
            return

        vals = self.tree.item(selecionados[0])["values"]
        ctrl_id = vals[0]
        status_atual = vals[5]
        ctrl = next((c for c in self.todos_controles if c["id"] == ctrl_id), None)
        if not ctrl:
            return

        janela = tk.Toplevel(self.root)
        janela.title(f"Remediação - {ctrl['id']} ({ctrl['controle_v8']})")
        janela.geometry("640x420")
        janela.transient(self.root)
        janela.grab_set()

        topo = tk.Frame(janela, bg="#1E293B", pady=12, padx=16)
        topo.pack(fill=tk.X)
        tk.Label(
            topo,
            text=f"{ctrl['id']} — {ctrl['titulo']}",
            font=("Segoe UI", 11, "bold"),
            fg="#F8FAFC",
            bg="#1E293B",
            wraplength=600,
            justify=tk.LEFT,
        ).pack(anchor=tk.W)

        cor_st = "#10B981" if status_atual == "CONFORME" else "#F87171"
        tk.Label(
            topo,
            text=f"Status Atual: {status_atual} | Severidade: {ctrl['severidade']} | Grupo: {ctrl['ig']}",
            font=("Segoe UI", 9, "bold"),
            fg=cor_st,
            bg="#1E293B",
        ).pack(anchor=tk.W, pady=(4, 0))

        corpo = tk.Frame(janela, padx=16, pady=12)
        corpo.pack(fill=tk.BOTH, expand=True)

        tk.Label(corpo, text="Passo a passo para resolução:", font=("Segoe UI", 10, "bold")).pack(anchor=tk.W, pady=(0, 6))

        txt_guia = tk.Text(corpo, wrap=tk.WORD, font=("Consolas", 10), height=11, bg="#F8FAFC", relief=tk.SOLID, borderwidth=1)
        txt_guia.insert("1.0", ctrl.get("guia_manual", "Sem instruções adicionais."))
        txt_guia.config(state=tk.DISABLED)
        txt_guia.pack(fill=tk.BOTH, expand=True)

        botoes = tk.Frame(janela, padx=16, pady=12)
        botoes.pack(fill=tk.X)

        def copiar_guia():
            self.root.clipboard_clear()
            self.root.clipboard_append(ctrl.get("guia_manual", ""))
            messagebox.showinfo("Copiado", "Instruções e comandos copiados para a área de transferência!", parent=janela)

        tk.Button(botoes, text="📋 Copiar Instruções", font=("Segoe UI", 9, "bold"), command=copiar_guia).pack(side=tk.LEFT)

        if ctrl.get("auto_fix") and status_atual != "CONFORME":
            def corrigir_agora():
                if messagebox.askyesno(
                    "Confirmar Correção",
                    f"Deseja que o sistema aplique a correção automática para {ctrl['id']} agora?",
                    parent=janela,
                ):
                    rc, _, err = ctrl["corrigir"]()
                    janela.destroy()
                    self.iniciar_auditoria()
                    if rc == 0:
                        messagebox.showinfo("Corrigido", f"Controle {ctrl['id']} corrigido com sucesso!")
                    else:
                        messagebox.showwarning("Aviso", err or "Falha ao aplicar correção. Execute como Administrador.")

            tk.Button(
                botoes,
                text="🛡️ Corrigir Automaticamente Agora",
                font=("Segoe UI", 9, "bold"),
                bg="#059669",
                fg="white",
                command=corrigir_agora,
            ).pack(side=tk.LEFT, padx=10)

        tk.Button(botoes, text="Fechar", font=("Segoe UI", 9), width=10, command=janela.destroy).pack(side=tk.RIGHT)

    def aplicar_hardening(self):
        selecionados = self.tree.selection()
        if selecionados:
            ids_alvo = [self.tree.item(i)["values"][0] for i in selecionados]
            alvos = [r for r in self.resultados if r["id"] in ids_alvo and not r["conforme"]]
        else:
            alvos = [r for r in self.resultados if not r["conforme"]]

        if not alvos:
            messagebox.showinfo("Sistema Seguro", "Nenhum controle não conforme pendente no filtro atual!")
            return

        if not messagebox.askyesno(
            "Confirmar Hardening",
            f"Deseja aplicar o hardening automático em {len(alvos)} salvaguarda(s) não conforme(s)?",
        ):
            return

        erros_manuais = []
        for ctrl in self.todos_controles:
            if any(r["id"] == ctrl["id"] for r in alvos):
                if not ctrl.get("auto_fix", True):
                    erros_manuais.append(ctrl["id"])
                    continue
                rc, _, err = ctrl["corrigir"]()
                if rc != 0:
                    erros_manuais.append(ctrl["id"])

        self.iniciar_auditoria()

        if erros_manuais:
            if messagebox.askyesno(
                "Intervenção Manual Necessária",
                f"Os controles {', '.join(erros_manuais)} exigem intervenção manual.\n\nDeseja abrir agora o passo a passo de como corrigi-los?",
            ):
                primeiro_id = erros_manuais[0]
                for item in self.tree.get_children():
                    if self.tree.item(item)["values"][0] == primeiro_id:
                        self.tree.selection_set(item)
                        self.abrir_guia_selecionado()
                        break
        else:
            messagebox.showinfo("Sucesso", "Hardening aplicado com sucesso! Reauditoria concluída.")

    def executar_rollback_selecionado(self):
        selecionados = self.tree.selection()
        if not selecionados:
            messagebox.showinfo("Selecione um Controle", "Clique em uma linha da tabela para reverter (rollback) sua configuração.")
            return

        ctrl_id = self.tree.item(selecionados[0])["values"][0]
        ctrl = next((c for c in self.todos_controles if c["id"] == ctrl_id), None)
        if not ctrl:
            return

        if not messagebox.askyesno(
            "Confirmar Rollback",
            f"Deseja reverter o controle {ctrl_id} ({ctrl['titulo']}) para o comportamento padrão anterior?",
        ):
            return

        rc, _, err = ctrl["rollback"]()
        self.iniciar_auditoria()

        if rc != 0:
            messagebox.showwarning("Aviso no Rollback", err or "Não foi possível reverter este controle automaticamente.")
        else:
            messagebox.showinfo("Rollback Concluído", f"Controle {ctrl_id} revertido com sucesso.")

    def exportar_relatorio(self):
        if not self.resultados:
            return
        caminho = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("Relatório HTML", "*.html"), ("Relatório JSON", "*.json")],
            initialfile=f"cis_v8_audit_{SISTEMA.lower()}_{datetime.date.today()}.html",
        )
        if not caminho:
            return

        if caminho.endswith(".html"):
            linhas_html = "".join(
                f"<tr><td>{r['id']}</td><td>{r['ig']}</td><td>{r['controle_v8']}</td><td>{r['titulo']}</td>"
                f"<td>{r['severidade']}</td><td><b>{r['status']}</b></td><td>{r['detalhe']}</td></tr>"
                for r in self.resultados
            )
            html = f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>Relatório CIS Controls v8.1</title>
<style>body{{font-family:Segoe UI,sans-serif;margin:24px}}table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ddd;padding:8px;text-align:left}}th{{background:#111827;color:#fff}}</style></head>
<body><h2>Relatório de Auditoria CIS Controls v8.1 ({SISTEMA})</h2>
<p>Data: {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')} | Filtro: {self.combo_ig.get()} | {self.lbl_score.cget('text')}</p>
<table><tr><th>Safeguard</th><th>IG</th><th>Controle CIS v8.1</th><th>Requisito</th><th>Severidade</th><th>Status</th><th>Diagnóstico</th></tr>
{linhas_html}</table></body></html>"""
            with open(caminho, "w", encoding="utf-8") as f:
                f.write(html)
        else:
            payload = {
                "timestamp": datetime.datetime.now().isoformat(),
                "framework": "CIS Controls v8.1",
                "sistema": SISTEMA,
                "filtro_ig": self.combo_ig.get(),
                "score": self.lbl_score.cget("text"),
                "controles": self.resultados,
            }
            with open(caminho, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)

        messagebox.showinfo("Exportado", f"Relatório salvo em:\n{caminho}")


if __name__ == "__main__":
    root = tk.Tk()
    app = CISHardeningApp(root)
    root.mainloop()