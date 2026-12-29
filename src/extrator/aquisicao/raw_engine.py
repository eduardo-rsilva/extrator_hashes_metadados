# -*- coding: utf-8 -*-
import argparse
import ctypes
from ctypes import wintypes
import json
import os
import subprocess
import sys
import time
import zlib

from ..caminhos import (
    is_running_compiled,
    obter_caminho_exe,
    obter_caminho_io_windows,
    obter_entrypoint_script,
)
from ..constantes import INTERVALO_ATUALIZACAO_BARRA_PREVISAO_PROGRESSO_TOTAL
from ..forense.hashing import finalize_hashes, init_hash_objects, parse_algos_csv
from .win32_raw import (
    CloseHandle,
    ProcessoHelperWin32,
    ReadFile,
    SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW,
    SetFilePointerEx,
    ShellExecuteExW,
    device_get_length_bytes,
    is_device_cdrom,
    is_elevated,
    open_device_readonly,
    release_raw_device_lock,
    traduzir_erro_windows,
    try_acquire_raw_device_lock,
)

# Códigos Win32 de desconexão/remoção física do dispositivo (não são bad blocks recuperáveis por zero-padding)
ERROS_WIN32_DESCONEXAO_FATAL = frozenset({
    2,     # ERROR_FILE_NOT_FOUND (dispositivo ejetado/removido)
    3,     # ERROR_PATH_NOT_FOUND
    21,    # ERROR_NOT_READY (unidade desconectada/não pronta)
    55,    # ERROR_DEV_NOT_EXIST (dispositivo não existe mais)
    433,   # ERROR_NO_SUCH_DEVICE (hardware removido abruptamente / cabo solto)
    1167,  # ERROR_DEVICE_NOT_CONNECTED (dispositivo desconectado no meio da leitura)
})

# Limita a amostra textual em memória/JSON para evitar explosão de RAM em mídias severamente danificadas
MAX_AMOSTRAS_ERROS_IO = 1000


def _escrever_json_atomico(caminho: str, payload: dict, *, indent: int | None = None) -> None:
    """Grava JSON em arquivo temporário no mesmo diretório e substitui atomicamente via os.replace."""
    caminho_io = obter_caminho_io_windows(caminho)
    pasta = os.path.dirname(os.path.abspath(caminho))
    if pasta:
        os.makedirs(obter_caminho_io_windows(pasta), exist_ok=True)
    caminho_tmp_io = obter_caminho_io_windows(f"{caminho}.tmp.{os.getpid()}")
    try:
        with open(caminho_tmp_io, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=indent)
            f.flush()
        os.replace(caminho_tmp_io, caminho_io)
    except Exception:
        try:
            if os.path.exists(caminho_tmp_io):
                os.remove(caminho_tmp_io)
        except OSError:
            pass
        raise


def raw_hash_device(
        device_path: str,
        algos: list[str],
        chunk_size: int,
        progress_json_path: str | None,
        cancel_flag_path: str | None,
        image_out_path: str | None = None
) -> dict:
    if not algos:
        raise ValueError("Nenhum algoritmo selecionado")

    h = open_device_readonly(device_path)

    # Prepara variáveis de resultado e o ponteiro de arquivo antes do try para garantir fechamento no finally
    f_img = None
    total = 0
    bytes_read_total = 0
    hash_objs = {}
    erros_io_registrados = []
    erros_io_total = 0
    bytes_zerados_total = 0

    try:
        # Prepara o arquivo de imagem de destino já protegido pelo finally de CloseHandle(h)
        if image_out_path:
            pasta_img = os.path.dirname(os.path.abspath(image_out_path))
            os.makedirs(obter_caminho_io_windows(pasta_img), exist_ok=True)
            f_img = open(obter_caminho_io_windows(image_out_path), "wb")

        cancel_flag_io = obter_caminho_io_windows(cancel_flag_path) if cancel_flag_path else None

        total = device_get_length_bytes(h)
        hash_objs = init_hash_objects(algos)
        buf = ctypes.create_string_buffer(chunk_size)

        # Mídias ópticas (CD/DVD) operam em setores de 2048 bytes; demais mídias em 512 bytes.
        tamanho_setor = 2048 if is_device_cdrom(device_path) else 512

        last_progress_write = 0.0
        last_cancel_check = 0.0  # <--- variável para controle de tempo

        while bytes_read_total < total:
            now = time.time()

            # --- VERIFICAÇÃO DE CANCELAMENTO OTIMIZADA ---
            # Checa o disco no máximo 2 vezes por segundo (a cada 0.5s),
            # em vez de checar a cada chunk de 1MB lido
            if cancel_flag_io and (now - last_cancel_check) >= 0.5:
                last_cancel_check = now
                if os.path.exists(cancel_flag_io):
                    return {
                        "bytes_total": total,
                        "bytes_read": bytes_read_total,
                        "hashes": {},
                        "cancelado": True
                    }

            to_read = chunk_size

            remaining = total - bytes_read_total
            if remaining < to_read:
                to_read = int(remaining)

            br = wintypes.DWORD(0)

            # ========================================================================
            # CHAVE DE DESENVOLVEDOR: MODO DE SIMULAÇÃO DE DANO FÍSICO (BAD BLOCKS)
            # Mude para True para testar a rotina de Zero-padding e Granularidade.
            # Mude para False para extrações reais (uso em produção).
            # ========================================================================
            MODO_SIMULACAO_BAD_BLOCKS = False

            OFFSETS_SIMULADOS = [
                10 * 1024 * 1024,  # 10 MB
                50 * 1024 * 1024,  # 50 MB
                100 * 1024 * 1024,  # 100 MB
                250 * 1024 * 1024  # 250 MB
            ]

            # --- SIMULAÇÃO NÍVEL MACRO (BLOCO GRANDE) ---
            simular_erro = False
            if MODO_SIMULACAO_BAD_BLOCKS:
                for offset in OFFSETS_SIMULADOS:
                    # Verifica se a leitura atual passa por cima de algum dos offsets defeituosos
                    if offset <= bytes_read_total < (offset + to_read):
                        simular_erro = True
                        break

            if simular_erro:
                ok = False
                # Força o Windows a registar o erro 23 (Erro de CRC / Bad Block)
                ctypes.windll.kernel32.SetLastError(23)
            else:
                # Se não esbarrou em nenhum erro simulado (ou se a simulação estiver desligada), faz a leitura real
                ok = ReadFile(h, buf, to_read, ctypes.byref(br), None)
            # ========================================================================

            if not ok:
                err = ctypes.get_last_error()
                msg_base = traduzir_erro_windows(err, "Falha de I/O")

                if not simular_erro and err in ERROS_WIN32_DESCONEXAO_FATAL:
                    raise RuntimeError(
                        f"AQUISIÇÃO INTERROMPIDA — DISPOSITIVO DESCONECTADO NO OFFSET {bytes_read_total}: "
                        f"{msg_base} Operação abortada para evitar geração de imagem/hash zerados."
                    )

                # =========================================================
                # INÍCIO DA GRANULARIDADE DE ERRO (FALLBACK DE LEITURA)
                # =========================================================
                # O chunk grande falhou. Lemos setor a setor (2048 B em CD/DVD ou 512 B nas demais mídias)
                # preservando eventual resto final (< tamanho_setor) e respeitando o cancelamento.
                buf_setor = ctypes.create_string_buffer(tamanho_setor)
                offset_no_chunk = 0

                while offset_no_chunk < to_read:
                    now_setor = time.time()
                    if cancel_flag_io and (now_setor - last_cancel_check) >= 0.5:
                        last_cancel_check = now_setor
                        if os.path.exists(cancel_flag_io):
                            return {
                                "bytes_total": total,
                                "bytes_read": bytes_read_total + offset_no_chunk,
                                "hashes": {},
                                "cancelado": True
                            }

                    setor_len = min(tamanho_setor, to_read - offset_no_chunk)
                    offset_atual_setor = bytes_read_total + offset_no_chunk
                    br_setor = wintypes.DWORD(0)

                    # Força o ponteiro para o setor atual
                    SetFilePointerEx(h, ctypes.c_longlong(offset_atual_setor), None, 0)

                    # --- SIMULAÇÃO NÍVEL MICROSCÓPICO (POR SETOR) ---
                    simular_erro_setor = False

                    if MODO_SIMULACAO_BAD_BLOCKS:
                        # Usa a mesma lista de offsets criada acima
                        for offset_sim in OFFSETS_SIMULADOS:
                            # Se o setor atual for exatamente o setor onde o erro foi plantado
                            if offset_sim <= offset_atual_setor < (offset_sim + setor_len):
                                simular_erro_setor = True
                                break

                    if simular_erro_setor:
                        ok_setor = False  # Mente que a leitura do setor falhou
                    else:
                        # Leitura real para setores saudáveis
                        ok_setor = ReadFile(h, buf_setor, setor_len, ctypes.byref(br_setor), None)
                    # =========================================================

                    if ok_setor and br_setor.value == setor_len:
                        # Sucesso! O setor está saudável.
                        data_setor = buf_setor.raw[:setor_len]
                    else:
                        err_setor = 23 if simular_erro_setor else ctypes.get_last_error()
                        if not simular_erro_setor and err_setor in ERROS_WIN32_DESCONEXAO_FATAL:
                            msg_setor = traduzir_erro_windows(err_setor, "Falha de I/O")
                            raise RuntimeError(
                                f"AQUISIÇÃO INTERROMPIDA — DISPOSITIVO DESCONECTADO NO OFFSET {offset_atual_setor}: "
                                f"{msg_setor} Operação abortada para evitar geração de imagem/hash zerados."
                            )

                        # O dano físico está exatamente neste setor (Real ou Simulado).
                        data_setor = b'\x00' * setor_len
                        bytes_zerados_total += setor_len
                        erros_io_total += 1
                        if len(erros_io_registrados) < MAX_AMOSTRAS_ERROS_IO:
                            erros_io_registrados.append(
                                f"Bad block isolado no offset {offset_atual_setor}: {msg_base}"
                            )

                    # Grava na imagem forense (se houver)
                    if f_img:
                        f_img.write(data_setor)

                    # Atualiza os hashes
                    for algo, obj in hash_objs.items():
                        if algo == "CRC32":
                            hash_objs["CRC32"] = zlib.crc32(data_setor, hash_objs["CRC32"])
                        else:
                            obj.update(data_setor)

                    offset_no_chunk += setor_len

                # Após processar o chunk problemático setor por setor,
                # avança o contador principal e reposiciona explicitamente o ponteiro do dispositivo
                # (caso o último setor do chunk tenha falhado e não tenha avançado o cursor do kernel).
                bytes_read_total += offset_no_chunk
                if bytes_read_total < total:
                    SetFilePointerEx(h, ctypes.c_longlong(bytes_read_total), None, 0)

                now = time.time()
                if progress_json_path and (now - last_progress_write) >= INTERVALO_ATUALIZACAO_BARRA_PREVISAO_PROGRESSO_TOTAL:
                    pct = int((bytes_read_total / total) * 100) if total else 0
                    tmp = {
                        "device": device_path,
                        "bytes_total": total,
                        "bytes_read": bytes_read_total,
                        "percent": pct,
                        "ts": now,
                    }
                    try:
                        _escrever_json_atomico(progress_json_path, tmp)
                    except Exception:
                        pass
                    last_progress_write = now

                continue
                # =========================================================
                # FIM DA GRANULARIDADE DE ERRO
                # =========================================================
            else:
                n = int(br.value)
                if n <= 0:
                    break
                data = buf.raw[:n]

            # --- SALVA O BLOCO NA IMAGEM FORENSE ---
            if f_img:
                f_img.write(data)
            # ---------------------------------------------

            for algo, obj in hash_objs.items():
                if algo == "CRC32":
                    hash_objs["CRC32"] = zlib.crc32(data, hash_objs["CRC32"])
                else:
                    obj.update(data)

            bytes_read_total += n

            now = time.time()
            if progress_json_path and (now - last_progress_write) >= INTERVALO_ATUALIZACAO_BARRA_PREVISAO_PROGRESSO_TOTAL:
                pct = int((bytes_read_total / total) * 100) if total else 0
                tmp = {
                    "device": device_path,
                    "bytes_total": total,
                    "bytes_read": bytes_read_total,
                    "percent": pct,
                    "ts": now,
                }
                try:
                    _escrever_json_atomico(progress_json_path, tmp)
                except Exception:
                    pass
                last_progress_write = now

        # Retorno normal (com ou sem zero-padding aplicado)
        return {
            "device": device_path,
            "bytes_total": total,
            "bytes_read": bytes_read_total,
            "hashes": finalize_hashes(hash_objs),
            "cancelado": False,
            "erros_io": erros_io_registrados,
            "erros_io_total": erros_io_total,
            "bytes_zerados": bytes_zerados_total
        }

    finally:
        # O finally sempre rodará, fechando a alça do disco, não importa como saiu.
        CloseHandle(h)
        if f_img:
            f_img.close()  # Garante que o arquivo da imagem seja fechado.


def _build_runas_command_args(params_list: list[str]) -> str:
    """
    Constrói a string de argumentos para o ShellExecuteW no Windows seguindo
    integralmente as regras de quoting MSVC/CRT (espaços, aspas internas,
    múltiplas barras invertidas antes de aspas ou no final e strings vazias).
    """
    return subprocess.list2cmdline([str(item) for item in params_list])


def relancar_elevado_com_handle(params_list: list[str]) -> tuple[int, ProcessoHelperWin32 | None]:
    """Relança o helper RAW elevado via ShellExecuteExW retornando (rc, monitor_processo).

    Retorna ``rc > 32`` em sucesso (junto com ``ProcessoHelperWin32`` quando ``hProcess`` é
    fornecido pelo Windows) ou ``rc <= 32`` em erro/cancelamento UAC (``0`` para cancelamento
    ``ERROR_CANCELLED=1223`` e ``5`` para ``ERROR_ACCESS_DENIED``).
    """
    if is_running_compiled():
        exe = obter_caminho_exe()
        args = _build_runas_command_args(params_list)
    else:
        exe = os.path.abspath(sys.executable)
        script = obter_entrypoint_script()
        args = _build_runas_command_args([script] + params_list)

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.hwnd = None
    sei.lpVerb = "runas"
    sei.lpFile = exe
    sei.lpParameters = args
    sei.lpDirectory = None
    sei.nShow = 1

    ok = ShellExecuteExW(ctypes.byref(sei))
    if ok:
        monitor = ProcessoHelperWin32(h_process=sei.hProcess) if sei.hProcess else None
        return 42, monitor

    err = ctypes.get_last_error()
    if err == 1223:  # ERROR_CANCELLED (usuário clicou em "Não" no UAC)
        return 0, None
    if err == 5:  # ERROR_ACCESS_DENIED
        return 5, None
    return (err if 0 < err <= 32 else 31), None


def relancar_elevado(params_list: list[str]) -> int:
    """Relança o helper RAW elevado retornando apenas o código inteiro (compatível com ShellExecuteW)."""
    rc, monitor = relancar_elevado_com_handle(params_list)
    if monitor is not None:
        monitor.fechar()
    return rc


def run_raw_helper_elevated(
        device_path: str,
        algos: list[str],
        chunk_size: int,
        out_json_path: str,
        progress_json_path: str,
        cancel_flag_path: str,
        image_out_path: str = "",
        process_out: dict | None = None,
) -> int:
    params = [
        "--raw-hash",
        "--device", device_path,
        "--algos", ",".join(algos),
        "--chunk", str(int(chunk_size)),
        "--out-json", out_json_path,
        "--progress-json", progress_json_path,
        "--cancel-flag", cancel_flag_path,
    ]
    if image_out_path:
        params.extend(["--image-out", image_out_path])

    if is_elevated():
        if is_running_compiled():
            exe = obter_caminho_exe()
            cmd = [exe] + params
        else:
            exe = os.path.abspath(sys.executable)
            script = obter_entrypoint_script()
            cmd = [exe, script] + params

        creationflags = 0
        if os.name == 'nt':
            creationflags = 0x08000000  # CREATE_NO_WINDOW

        proc = subprocess.Popen(cmd, creationflags=creationflags)
        if process_out is not None:
            process_out["monitor"] = ProcessoHelperWin32(popen=proc)
        return 42  # Qualquer número > 32 significa sucesso

    rc, monitor = relancar_elevado_com_handle(params)
    if process_out is not None:
        process_out["monitor"] = monitor
    elif monitor is not None:
        monitor.fechar()
    return rc


def cli_raw_mode_main(argv=None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--raw-hash", action="store_true")
    parser.add_argument("--device", default="")
    parser.add_argument("--algos", default="SHA-256,SHA-512")
    parser.add_argument("--chunk", type=int, default=1024 * 1024)
    parser.add_argument("--out-json", default="")
    parser.add_argument("--progress-json", default="")
    parser.add_argument("--cancel-flag", default="")
    parser.add_argument("--image-out", default="")
    args, _ = parser.parse_known_args(argv)

    if not args.raw_hash:
        return 0

    # Este caminho precisa rodar elevado para abrir PhysicalDrive/volume raw
    if os.name != "nt":
        raise SystemExit("RAW só é suportado no Windows")

    algos = parse_algos_csv(args.algos)
    out_path = args.out_json.strip()
    prog_path = args.progress_json.strip() or None
    cancel_path = args.cancel_flag.strip() or None

    if not out_path:
        raise SystemExit("Parâmetro --out-json é obrigatório")

    img_out = args.image_out.strip() or None

    # VALIDAÇÃO DE SEGURANÇA: Aborta a operação se o escopo exigido for hardware físico de mídia óptica (\\.\CDROM*).
    # Mídias ópticas (CD/DVD) devem ser acessadas pelo volume lógico (ex.: \\.\D:).
    is_optical_hardware_scope = args.device.strip().upper().startswith("\\\\.\\CDROM")
    if is_optical_hardware_scope:
        payload = {"ok": False,
                   "error": "OPERAÇÃO ABORTADA: A extração física de hardware não é suportada nativamente em mídias ópticas (CD/DVD). O acesso deve ser feito pelo volume lógico."}
        _escrever_json_atomico(out_path, payload, indent=2)
        return 0

    lock_f = None
    try:
        lock_f, lock_path = try_acquire_raw_device_lock(args.device)
        if lock_f is None:
            payload = {
                "ok": False,
                "error": f"JÁ EXISTE AQUISIÇÃO RAW EM ANDAMENTO PARA ESTE DRIVE: {args.device}"
            }
            _escrever_json_atomico(out_path, payload, indent=2)
            return 0

        res = raw_hash_device(
            device_path=args.device,
            algos=algos,
            chunk_size=max(4096, int(args.chunk)),
            progress_json_path=prog_path,
            cancel_flag_path=cancel_path,
            image_out_path=img_out
        )
        if res.get("cancelado"):
            payload = {"ok": False, "error": "OPERAÇÃO CANCELADA PELO USUÁRIO"}
        else:
            payload = {"ok": True, "result": res}
    except RuntimeError as e:
        payload = {"ok": False, "error": str(e)}
    except Exception as e:
        payload = {"ok": False, "error": repr(e)}

    finally:
        if lock_f:
            release_raw_device_lock(lock_f)

    _escrever_json_atomico(out_path, payload, indent=2)

    return 0
