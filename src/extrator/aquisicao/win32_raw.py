# -*- coding: utf-8 -*-
import ctypes
from ctypes import wintypes
import msvcrt
import os
import re
import tempfile

###################### BLOCO PARA GERAÇÃO DE HASH BIT A BIT DE UNIDADES (INÍCIO) ##########################
kernel32 = ctypes.windll.kernel32
shell32 = ctypes.windll.shell32

INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080

DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT_DIR = 1
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6


def _ctl_code(device_type, function, method, access):
    return (device_type << 16) | (access << 14) | (function << 2) | method


FILE_DEVICE_DISK = 0x00000007
FILE_DEVICE_VOLUME = 0x00000056
METHOD_BUFFERED = 0
FILE_ANY_ACCESS = 0

IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C
IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = _ctl_code(FILE_DEVICE_VOLUME, 0, METHOD_BUFFERED, FILE_ANY_ACCESS)


class GET_LENGTH_INFORMATION(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_ulonglong)]  # c_ulonglong (64 bits) em vez de LARGE_INTEGER evita bugs de alinhamento no ctypes


class DISK_EXTENT(ctypes.Structure):
    _fields_ = [
        ("DiskNumber", wintypes.DWORD),
        ("StartingOffset", ctypes.c_ulonglong),
        ("ExtentLength", ctypes.c_ulonglong),
    ]


class VOLUME_DISK_EXTENTS(ctypes.Structure):
    _fields_ = [
        ("NumberOfDiskExtents", wintypes.DWORD),
        ("Extents", DISK_EXTENT * 1),  # placeholder; vamos ler buffer bruto
    ]


# Use ctypes.WinDLL com use_last_error=True para capturar falhas reais
kernel32_le = ctypes.WinDLL("kernel32", use_last_error=True)

CreateFileW = kernel32_le.CreateFileW
CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
    wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
]
CreateFileW.restype = wintypes.HANDLE

ReadFile = kernel32_le.ReadFile
ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
ReadFile.restype = wintypes.BOOL

SetFilePointerEx = kernel32_le.SetFilePointerEx
SetFilePointerEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_longlong,
    ctypes.POINTER(ctypes.c_longlong),
    wintypes.DWORD,
]
SetFilePointerEx.restype = wintypes.BOOL

CloseHandle = kernel32_le.CloseHandle
CloseHandle.argtypes = [wintypes.HANDLE]
CloseHandle.restype = wintypes.BOOL

WAIT_OBJECT_0 = 0x00000000
STILL_ACTIVE = 259
SEE_MASK_NOCLOSEPROCESS = 0x00000040

WaitForSingleObject = kernel32_le.WaitForSingleObject
WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
WaitForSingleObject.restype = wintypes.DWORD

GetExitCodeProcess = kernel32_le.GetExitCodeProcess
GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
GetExitCodeProcess.restype = wintypes.BOOL


class SHELLEXECUTEINFOW(ctypes.Structure):
    """Estrutura Win32 SHELLEXECUTEINFOW (112 bytes em x64) para ShellExecuteExW com handle de processo."""

    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", wintypes.LPVOID),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


shell32_le = ctypes.WinDLL("shell32", use_last_error=True)
ShellExecuteExW = shell32_le.ShellExecuteExW
ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
ShellExecuteExW.restype = wintypes.BOOL


class ProcessoHelperWin32:
    """Monitora o ciclo de vida do processo auxiliar RAW (Popen ou handle hProcess do ShellExecuteExW)."""

    def __init__(self, *, popen=None, h_process=None):
        self._popen = popen
        self._h_process = h_process if h_process else None

    def ja_encerrou(self) -> bool:
        """Retorna True se o processo filho monitorado já tiver encerrado."""
        if self._popen is not None:
            return self._popen.poll() is not None
        if self._h_process:
            return WaitForSingleObject(self._h_process, 0) == WAIT_OBJECT_0
        return False

    def obter_codigo_saida(self):
        """Retorna o código de saída do processo encerrado (ou None se indisponível/ativo)."""
        if self._popen is not None:
            return self._popen.poll()
        if self._h_process:
            codigo = wintypes.DWORD(0)
            if GetExitCodeProcess(self._h_process, ctypes.byref(codigo)):
                if codigo.value != STILL_ACTIVE:
                    return int(codigo.value)
        return None

    def fechar(self) -> None:
        """Fecha o handle Win32 hProcess de forma idempotente."""
        if self._h_process:
            try:
                CloseHandle(self._h_process)
            except Exception:
                pass
            self._h_process = None

DeviceIoControl = kernel32_le.DeviceIoControl
DeviceIoControl.argtypes = [
    wintypes.HANDLE, wintypes.DWORD,
    wintypes.LPVOID, wintypes.DWORD,
    wintypes.LPVOID, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID
]
DeviceIoControl.restype = wintypes.BOOL

GetDriveTypeW = kernel32_le.GetDriveTypeW
GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
GetDriveTypeW.restype = wintypes.UINT


def is_elevated() -> bool:
    try:
        # Forma muito mais simples e confiável para .exe
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def traduzir_erro_windows(err_code: int, operacao: str) -> str:
    """Traduz códigos de erro obscuros do Windows para termos forenses claros."""
    erros = {
        1: "Função Inválida: O dispositivo ou sistema de arquivos não suporta esta operação de baixo nível (Pode ser uma unidade de rede ou RAM Disk).",
        2: "Arquivo/Caminho Não Encontrado: O dispositivo físico não foi localizado. Ele pode ter sido ejetado ou a numeração do PhysicalDrive mudou.",
        3: "Caminho Não Encontrado: O volume ou dispositivo não existe mais no sistema.",
        5: "Acesso Negado: O Windows bloqueou a leitura de baixo nível. Causas comuns: Falta de elevação (UAC), disco encriptado (BitLocker) ou bloqueio ativo do Antivírus/EDR.",
        21: "Dispositivo Não Pronto: A unidade não respondeu. Comum em leitores de cartão vazios, unidades virtuais (VHDs) não montadas ou falha lógica.",
        23: "Erro de Dados (CRC): [FALHA DE HARDWARE] Ocorreu um Erro de Verificação Cíclica de Redundância. O disco possui setores fisicamente danificados ou corrupção severa.",
        27: "Setor Não Encontrado: [FALHA DE HARDWARE] A agulha ou controladora não conseguiu localizar o setor físico no disco.",
        32: "Violação de Compartilhamento: Outro processo (ou o próprio Windows) está com acesso exclusivo bloqueando a unidade.",
        55: "Dispositivo Inexistente (DEV_NOT_EXIST): O recurso ou unidade de armazenamento não está mais disponível no sistema.",
        433: "Dispositivo Inexistente (NO_SUCH_DEVICE): O hardware foi removido ou desconectado abruptamente (cabo solto/ejetado) no meio da leitura de baixo nível.",
        1117: "Erro de Dispositivo de E/S (I/O): [FALHA CRÍTICA] O dispositivo de armazenamento falhou fisicamente ou a controladora travou durante a transferência de dados.",
        1167: "Dispositivo Não Conectado: O pendrive/disco foi fisicamente removido no meio da operação de leitura."
    }

    descricao = erros.get(err_code, f"Erro desconhecido documentado pela Microsoft.")
    return f"Falha na operação '{operacao}' (Código OS: {err_code}) -> {descricao}"


def open_device_query(device_path: str) -> int:
    """Abre um volume/dispositivo com dwDesiredAccess=0 (somente consulta de metadados, sem exigir UAC)."""
    h = CreateFileW(
        device_path,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None
    )
    if h == INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        msg = traduzir_erro_windows(err, "CreateFileW (Consultar Unidade)")
        raise RuntimeError(f"Erro ao tentar consultar: {device_path}\n{msg}")
    return h


def open_device_readonly(device_path: str) -> int:
    h = CreateFileW(
        device_path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None
    )
    if h == INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        msg = traduzir_erro_windows(err, "CreateFileW (Abrir Unidade)")
        raise RuntimeError(f"Erro ao tentar acessar: {device_path}\n{msg}")
    return h


def device_get_length_bytes(handle: int) -> int:
    out = GET_LENGTH_INFORMATION()
    br = wintypes.DWORD(0)
    ok = DeviceIoControl(handle, IOCTL_DISK_GET_LENGTH_INFO, None, 0, ctypes.byref(out), ctypes.sizeof(out), ctypes.byref(br), None)
    if not ok:
        err = ctypes.get_last_error()
        msg = traduzir_erro_windows(err, "DeviceIoControl (Medir Tamanho)")
        raise RuntimeError(msg)
    return int(out.Length)


def obter_tamanho_dispositivo_seguro(device_path: str) -> int:
    """Abre o dispositivo RAW somente leitura, consulta o tamanho em bytes e garante CloseHandle mesmo em erro."""
    try:
        h_origem = open_device_readonly(device_path)
        try:
            return device_get_length_bytes(h_origem)
        finally:
            CloseHandle(h_origem)
    except Exception:
        return 0


# noinspection PyTypeChecker
def volume_to_physical_drives(volume_device: str) -> list[int]:
    """Mapeia um volume lógico (ex.: ``\\\\.\\C:``) para seus discos físicos sem exigir elevação UAC."""
    h = open_device_query(volume_device)
    try:
        buf_size = 4096
        buf = ctypes.create_string_buffer(buf_size)
        br = wintypes.DWORD(0)
        ok = DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, 0, buf, buf_size, ctypes.byref(br), None)
        if not ok:
            err = ctypes.get_last_error()
            raise OSError(err, f"DeviceIoControl(IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS) falhou. Erro OS: {err}")

        num = int.from_bytes(buf.raw[0:4], "little", signed=False)
        drives = []
        offset = 8 # Pula o DWORD e o padding para chegar no array de extents (alinhamento de 64 bits)
        extent_size = ctypes.sizeof(DISK_EXTENT)
        for _ in range(num):
            ext = DISK_EXTENT.from_buffer_copy(buf.raw[offset:offset+extent_size])
            drives.append(int(ext.DiskNumber))
            offset += extent_size
        return sorted(set(drives))
    finally:
        CloseHandle(h)


def normalize_drive_root(drive_letter: str) -> str:
    d = drive_letter.strip().replace("/", "\\")
    if len(d) >= 2 and d[1] == ":":
        return d[0].upper() + ":\\"
    raise ValueError("Drive inválido (use tipo E: ou E:\\)")


def drive_root_to_volume_device(drive_root: str) -> str:
    # "E:\\" -> "\\\\.\\E:"
    return r"\\.\{}".format(drive_root[0].upper() + ":")


def get_drive_type(drive_root: str) -> int:
    return int(GetDriveTypeW(wintypes.LPCWSTR(drive_root)))


def is_device_cdrom(device_path: str) -> bool:
    """Detecta de forma robusta se a unidade/caminho selecionado pertence a um CD/DVD (Mídia Óptica)."""
    s = device_path.strip().upper()
    # 1. Checa se o caminho contém uma letra de volume (Ex: \\.\E: ou E:\) e valida com a API
    match = re.search(r'([A-Z]):', s)
    if match:
        letra = match.group(1)
        return get_drive_type(f"{letra}:\\") == DRIVE_CDROM
    # 2. Fallback para nomes de dispositivos físicos ópticos nativos do Windows
    if s.startswith("\\\\.\\CDROM"):
        return True
    return False


def _raw_lock_key_from_device(device_path: str) -> list[str]:
    """Descobre os discos físicos reais associados ao caminho selecionado."""
    s = (device_path or "").upper().strip()

    # 1. Se já for um disco físico (ex: \\.\PhysicalDrive0)
    if s.startswith("\\\\.\\PHYSICALDRIVE"):
        n = "".join(ch for ch in s.split("PHYSICALDRIVE", 1)[1] if ch.isdigit())
        if n:
            return [f"PD_{n}"]

    # 2. Se for um volume lógico (ex: \\.\C:)
    elif s.startswith("\\\\.\\") and len(s) >= 6 and s[5] == ":":
        try:
            # Usa sua função nativa para descobrir de qual disco físico esse volume faz parte
            drives = volume_to_physical_drives(device_path)
            if drives:
                # Se o volume for um RAID, pode estar em mais de um disco, retorna todos
                return [f"PD_{d}" for d in drives]
        except Exception:
            pass

    # 3. Fallback (unidades de rede mapeadas, pendrives não identificáveis, etc)
    safe = "".join(ch if ch.isalnum() else "_" for ch in s)
    return [f"DEV_{safe[:40]}"]


def try_acquire_raw_device_lock(device_path: str):
    """Tenta travar todos os discos físicos base associados à unidade requerida."""
    keys = _raw_lock_key_from_device(device_path)
    acquired_files = []

    for key in keys:
        lock_path = os.path.join(tempfile.gettempdir(), f"ERS_IC_NIC_RAW_LOCK_{key}.lock")
        f = None
        try:
            f = open(lock_path, "a+b")
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)  # Falha imediato se ocupado
            acquired_files.append(f)
        except OSError:
            if f is not None:
                try:
                    f.close()
                except Exception:
                    pass
            # Se falhou ao travar este disco, SOLTA todos os outros que já tinha conseguido antes de negar
            release_raw_device_lock(acquired_files)
            return None, lock_path

    return acquired_files, "locked"


def release_raw_device_lock(files_list):
    """Libera todos os locks adquiridos."""
    if not files_list:
        return

    # Garante que funciona caso passe um único arquivo ou uma lista
    if not isinstance(files_list, list):
        files_list = [files_list]

    for f in files_list:
        try:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        except Exception:
            pass
        try:
            f.close()
        except Exception:
            pass
