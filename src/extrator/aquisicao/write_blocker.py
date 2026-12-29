# -*- coding: utf-8 -*-
import subprocess
import winreg


def verificar_status_wb() -> bool:
    """Verifica de forma silenciosa se o bloqueio de escrita USB está ativo no registro."""
    try:
        chave = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies")
        try:
            valor, _ = winreg.QueryValueEx(chave, "WriteProtect")
            return valor == 1
        finally:
            winreg.CloseKey(chave)
    except Exception:
        return False


def definir_write_blocker_registro(valor: int):
    """Executa 'reg.exe add' via PowerShell com UAC para gravar WriteProtect (0 ou 1) no Registro."""
    # O comando 'reg.exe add' é a forma mais nativa e estável do Windows.
    # Ele cria a pasta StorageDevicePolicies caso não exista e injeta o DWORD silenciosamente (/f).
    argumentos_reg = f"add HKLM\\SYSTEM\\CurrentControlSet\\Control\\StorageDevicePolicies /v WriteProtect /t REG_DWORD /d {valor} /f"

    comando = [
        "powershell",
        "-NoProfile",
        "-WindowStyle", "Hidden",
        "-Command",
        f"Start-Process -FilePath 'reg.exe' -ArgumentList '{argumentos_reg}' -Verb RunAs -WindowStyle Hidden -Wait"
    ]

    # Ao rodar isso, apenas o comando 'reg.exe' pedirá permissão de Administrador (UAC).
    # O programa Python ficará aguardando o usuário clicar em "Sim" ou "Não" na tela do Windows.
    subprocess.run(comando, creationflags=0x08000000)
