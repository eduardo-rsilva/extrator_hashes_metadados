# -*- coding: utf-8 -*-
import os
import re
import shutil
import subprocess
import tempfile
import time
import unicodedata
import uuid

from ..caminhos import (
    obter_caminho_curto_dos,
    obter_caminho_ewfacquire,
    obter_caminho_ewfverify,
    obter_caminho_io_windows,
)
from .win32_raw import CloseHandle, device_get_length_bytes, open_device_readonly

_REGEX_EXTENSAO_SEGMENTO_EWF = re.compile(r"^\.e(?:\d{2}|[a-z]{2})$", re.IGNORECASE)


def _preparar_caminho_base_destino_ewf(caminho_destino: str) -> str:
    """Remove extensão .e01 e converte apenas a pasta pai para 8.3, preservando o nome-base exato.

    Evita que sobrescritas em arquivos .e01 existentes sejam convertidas para 8.3 (ex.: IMAGEM~1),
    o que faria o ewfacquire gravar IMAGEM~1.ewf.log em vez do nome longo esperado pela GUI.
    """
    caminho_norm = os.path.normpath(str(caminho_destino))
    if caminho_norm.lower().endswith(".e01"):
        caminho_norm = caminho_norm[:-4]
    pasta_pai, nome_base = os.path.split(caminho_norm)
    if pasta_pai:
        pasta_pai = obter_caminho_curto_dos(pasta_pai)
        return os.path.normpath(os.path.join(pasta_pai, nome_base))
    return nome_base


def listar_segmentos_imagem_ewf(caminho_imagem: str) -> list[str]:
    """Lista e ordena todos os segmentos EWF (.E01..E99 e .EAA..EZZ) na pasta da imagem.

    Usa os.listdir + obter_caminho_io_windows em vez de glob.glob para suportar colchetes
    ('[', ']') no caminho e diretórios acima de MAX_PATH.
    """
    base_name = os.path.splitext(str(caminho_imagem))[0]
    pasta_pai, prefixo_base = os.path.split(base_name)
    if not pasta_pai:
        pasta_pai = "."

    pasta_io = obter_caminho_io_windows(pasta_pai)
    if not os.path.isdir(pasta_io):
        return []

    prefixo_lower = prefixo_base.lower()
    segmentos = []
    for nome in os.listdir(pasta_io):
        stem, ext = os.path.splitext(nome)
        if stem.lower() == prefixo_lower and _REGEX_EXTENSAO_SEGMENTO_EWF.match(ext):
            segmentos.append(os.path.join(pasta_pai, nome))

    # Ordenação forense: segmentos numéricos (.e01..e99) antes dos alfabéticos (.eaa..ezz)
    def _chave_ordenacao(caminho_seg: str) -> tuple[int, str]:
        ext_low = os.path.splitext(caminho_seg)[1].lower()
        is_alpha = 1 if (len(ext_low) == 4 and ext_low[2:].isalpha()) else 0
        return (is_alpha, ext_low)

    segmentos.sort(key=_chave_ordenacao)
    return segmentos


def _decodificar_saida_powershell(raw_bytes: bytes) -> str:
    """Decodifica logs gerados pelo PowerShell/Tee-Object (UTF-16LE, UTF-8 ou CP1252) preservando acentos."""
    if not raw_bytes:
        return ""

    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        texto = raw_bytes.decode("utf-16", errors="replace")
    elif b"\x00" in raw_bytes:
        # UTF-16LE sem BOM (comum quando o PowerShell grava em UTF-16 sem cabeçalho)
        texto = raw_bytes.decode("utf-16-le", errors="replace")
    else:
        try:
            texto = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            texto = raw_bytes.decode("cp1252", errors="replace")

    # Remove qualquer caractere nulo residual para não truncar o Clipboard do Windows
    return texto.replace("\x00", "")


def _formatar_literal_ps(texto: str) -> str:
    """Envolve texto em literal PowerShell de aspas simples (sem expansão de $, ` ou aspas duplas)."""
    return "'" + str(texto).replace("'", "''") + "'"


def _higienizar_metadado_ewf(texto: str, max_len: int) -> str:
    """Normaliza acentos para ASCII, achata quebras de linha e trunca metadados CLI do ewfacquire."""
    if not texto:
        return ""
    texto = str(texto)
    # O ewfacquire/header E01 clássico descarta caracteres fora da tabela ASCII (ex.: "Operação" -> "Operao").
    # Normaliza via NFKD para preservar as letras-base ("Operacao", "Nao informado") apenas nos metadados E01.
    texto = texto.replace("—", "-").replace("–", "-")
    texto = unicodedata.normalize("NFKD", texto).encode("ascii", "ignore").decode("ascii")
    texto = texto.replace("\r\n", " - ").replace("\n", " - ").replace("\r", "")
    return texto[:max_len]


def _formatar_arg_nativo_ps(valor: str) -> str:
    """Formata um argumento para executável nativo em PowerShell 5.1 usando literal de aspas simples.

    Evita expansão de `$`/crase e injeção de comandos no PowerShell, além de aplicar o escape
    esperado pelo parser MSVC/CRT para aspas duplas internas e barras invertidas finais.
    """
    s = str(valor)
    s = re.sub(r'(\\*)"', r'\1\1\\"', s)
    if any(ch in s for ch in (" ", "\t")):
        s = re.sub(r'(\\+)$', r'\1\1', s)
    return _formatar_literal_ps(s)


def _montar_comando_ps_ewfverify(
    caminho_ewfverify: str,
    caminho_imagem: str,
    caminho_log_temp: str,
) -> str:
    """Monta comando PowerShell seguro (aspas simples + StreamWriter imune a '['/']') para ewfverify."""
    log_literal = _formatar_literal_ps(caminho_log_temp)
    return (
        f"$ewfLogSw = New-Object System.IO.StreamWriter({log_literal}, $false, [System.Text.Encoding]::UTF8); "
        f"try {{ & {_formatar_literal_ps(caminho_ewfverify)} "
        f"-d md5,sha256 {_formatar_arg_nativo_ps(caminho_imagem)} 2>&1 "
        "| ForEach-Object { $l = if ($null -ne $_) { $_.ToString() } else { '' }; Write-Output $l; $ewfLogSw.WriteLine($l) } "
        "} finally { $ewfLogSw.Close() }"
    )


def _montar_script_ps1_ewfacquire(
    caminho_ewf: str,
    caminho_destino: str,
    caminho_log_ewf: str,
    caminho_log_temp: str,
    device_path: str,
    metadados: dict | None,
) -> str:
    """Monta o conteúdo do script .ps1 usando array de argumentos em literais de aspas simples."""
    meta = metadados or {}
    args = [
        "-u",
        "-c", "fast",
        "-t", caminho_destino,
        "-l", caminho_log_ewf,  # Ativa a gravação do log físico
        "-d", "sha256",  # -d (Digest) adiciona o SHA-256 ao lado do MD5 padrão
        "-w",  # Preenche setores com erro de leitura com zeros (Zero-fill/wipe)
    ]

    tamanho_split = str(meta.get("split") or "").strip()
    if tamanho_split:
        args.extend(["-S", tamanho_split])

    # Limites seguros: 1500 para descrição e 255 para campos curtos.
    caso = _higienizar_metadado_ewf(str(meta.get("caso") or "").strip(), 255)
    if caso:
        args.extend(["-C", caso])

    descricao = _higienizar_metadado_ewf(str(meta.get("descricao") or "").strip(), 1500)
    if descricao:
        args.extend(["-D", descricao])

    laudo = _higienizar_metadado_ewf(str(meta.get("laudo") or "").strip(), 255)
    if laudo:
        args.extend(["-E", laudo])

    perito = _higienizar_metadado_ewf(str(meta.get("perito") or "").strip(), 255)
    if perito:
        args.extend(["-e", perito])

    args.append(device_path)

    args_ps = ", ".join(_formatar_arg_nativo_ps(arg) for arg in args)
    log_literal = _formatar_literal_ps(caminho_log_temp)
    return (
        f"$ewfArgs = @({args_ps})\n"
        f"$ewfLogSw = New-Object System.IO.StreamWriter({log_literal}, $false, [System.Text.Encoding]::UTF8)\n"
        "try {\n"
        f"    & {_formatar_literal_ps(caminho_ewf)} @ewfArgs 2>&1 "
        "| ForEach-Object { $l = if ($null -ne $_) { $_.ToString() } else { '' }; Write-Output $l; $ewfLogSw.WriteLine($l) }\n"
        "} finally {\n"
        "    $ewfLogSw.Close()\n"
        "}\n"
        "exit $LASTEXITCODE\n"
    )


def verificar_integridade_automatica(caminho_imagem_e01, hash_sha256_log, on_tick=None):
    """Roda o ewfverify em um terminal visível nativo e resolve o erro de UTF-16 do PowerShell."""
    caminho_ewfverify = obter_caminho_ewfverify()
    if not caminho_ewfverify:
        return False, "   ⚠️ Erro: O executável 'ewfverify.exe' não foi localizado. Validação automática pulada."

    caminho_ewfverify = obter_caminho_curto_dos(caminho_ewfverify)
    caminho_limpo = obter_caminho_curto_dos(caminho_imagem_e01)
    comando_str = f'"{caminho_ewfverify}" -d md5,sha256 "{caminho_limpo}"'

    # Arquivo temporário em %TEMP% com nome ASCII/UUID (imune a colchetes '[', ']' e MAX_PATH do destino)
    caminho_log_temp = os.path.join(tempfile.gettempdir(), f"ers_ewf_verify_{uuid.uuid4().hex}.txt")

    # O Tee-Object joga a saída na tela do PowerShell e salva no arquivo simultaneamente
    comando_ps = _montar_comando_ps_ewfverify(caminho_ewfverify, caminho_limpo, caminho_log_temp)
    comando = ["powershell", "-NoProfile", "-Command", comando_ps]

    try:
        # 0x00000010 = CREATE_NEW_CONSOLE (Força o Windows a abrir a janela do terminal para o perito)
        creationflags = 0x00000010 if os.name == 'nt' else 0

        processo = subprocess.Popen(comando, creationflags=creationflags)

        # Pulmão da interface principal enquanto o terminal trabalha
        while processo.poll() is None:
            if on_tick is not None:
                on_tick()
            time.sleep(0.1)

        # Lê o log bruto em BYTES e decodifica preservando UTF-16LE/UTF-8/CP1252 sem bytes nulos
        saida_terminal = ""
        if os.path.exists(caminho_log_temp):
            with open(caminho_log_temp, "rb") as f:
                raw_bytes = f.read()
                saida_terminal = _decodificar_saida_powershell(raw_bytes)

        match = re.search(r"SHA256 hash calculated over data:\s+([a-fA-F0-9]{64})", saida_terminal, re.IGNORECASE)
        match_md5 = re.search(r"MD5 hash calculated over data:\s+([a-fA-F0-9]{32})", saida_terminal, re.IGNORECASE)

        if match:
            hash_recalculado = match.group(1).upper()
            hash_original = hash_sha256_log.upper()
            md5_recalc = match_md5.group(1).upper() if match_md5 else "N/A"

            if hash_recalculado == hash_original:
                return True, f"   ✅ INTEGRIDADE CONFIRMADA MATEMATICAMENTE VIA EWFVERIFY\n   Comando executado: {comando_str}\n   MD5 Recalculado:     {md5_recalc}\n   SHA-256 Recalculado: {hash_recalculado}"
            else:
                return False, f"   ❌ ALERTA CRÍTICO: QUEBRA DE INTEGRIDADE!\n   Comando: {comando_str}\n   SHA-256 Original:    {hash_original}\n   SHA-256 Recalculado: {hash_recalculado}"
        else:
            return False, f"   ⚠️ Erro: Não foi possível localizar a linha do SHA-256.\n\n--- SAÍDA BRUTA DO EWFVERIFY ---\n{saida_terminal}\n--------------------------------"

    except Exception as e:
        return False, f"   ⚠️ Erro crítico na execução do ewfverify: {e}"
    finally:
        if os.path.exists(caminho_log_temp):
            try:
                os.remove(caminho_log_temp)
            except Exception:
                pass


def _montar_comando_ps_uac_runner(caminho_script_ps1: str, *, elevar_uac: bool = True) -> list[str]:
    """Monta o comando PowerShell que invoca o script .ps1 via Start-Process com quoting seguro.

    No Windows PowerShell 5.1, ``Start-Process -ArgumentList @(...)`` concatena o array com
    espaço simples sem adicionar aspas ao redor de argumentos contendo espaços. Envolver
    ``$scriptPath`` em aspas duplas garante execução mesmo quando ``%TEMP%`` possui espaços,
    acentos, apóstrofos, cifrões ou colchetes.
    """
    caminho_script_ps1_ps = _formatar_literal_ps(caminho_script_ps1)
    verb_part = "-Verb RunAs " if elevar_uac else ""
    window_style = "Normal" if elevar_uac else "Hidden"
    return [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-Command",
        f"$scriptPath = {caminho_script_ps1_ps}; "
        "$scriptArg = '\"' + ($scriptPath -replace '\"', '\\\"') + '\"'; "
        f"$argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', '{window_style}', '-File', $scriptArg); "
        f"try {{ $p = Start-Process -FilePath 'powershell' -ArgumentList $argList {verb_part}-Wait -PassThru -ErrorAction Stop; "
        "if ($null -ne $p) { exit $p.ExitCode } else { exit 1 } } catch { exit 1 }",
    ]


def executar_aquisicao_e01_ewf(
        device_path,
        caminho_destino,
        metadados,
        on_tick=None,
        confirmar_espaco_insuficiente=None
):
    """Executa o ewfacquire com UAC, corrigindo caminhos e mantendo a GUI fluida."""
    caminho_ewf = obter_caminho_ewfacquire()
    if not caminho_ewf:
        raise FileNotFoundError("O executável 'ewfacquire.exe' não foi localizado.")

    caminho_ewf = obter_caminho_curto_dos(caminho_ewf)
    caminho_destino = _preparar_caminho_base_destino_ewf(caminho_destino)

    # ---> VALIDAÇÃO PREVENTIVA DE ESPAÇO (Formato E01) <---
    # Captura o tamanho bruto da origem usando a API de baixo nível do programa
    tamanho_origem_bytes = 0
    try:
        h_origem = open_device_readonly(device_path)
        try:
            tamanho_origem_bytes = device_get_length_bytes(h_origem)
        finally:
            # Garante que o handle seja fechado mesmo se der erro na leitura dos bytes
            CloseHandle(h_origem)
    except Exception:
        pass

    if tamanho_origem_bytes > 0:
        try:
            dir_destino = os.path.dirname(caminho_destino)
            uso_destino = shutil.disk_usage(obter_caminho_io_windows(dir_destino))
            espaco_livre = uso_destino.free

            # Margem de segurança de 100 MB para logs e metadados E01
            folga = 100 * 1024 * 1024
            espaco_necessario = tamanho_origem_bytes + folga

            if espaco_livre < espaco_necessario:
                if confirmar_espaco_insuficiente is not None:
                    continuar = confirmar_espaco_insuficiente(tamanho_origem_bytes, espaco_livre)
                    if not continuar:
                        raise RuntimeError("Operação cancelada pelo usuário (Espaço insuficiente no destino).")
        except Exception as e:
            if "Operação cancelada" in str(e):
                raise
    # -----------------------------------------------------------------------

    if metadados is None:
        metadados = {}

    # CORREÇÃO 1: Normaliza o caminho para forçar o uso exclusivo de barras invertidas (\)
    # Isso evita o erro "\\?\D:\/" no C++ do ewfacquire
    caminho_destino = os.path.normpath(caminho_destino)
    caminho_ewf_norm = os.path.normpath(caminho_ewf)

    # Criamos o caminho do log baseado no caminho de destino
    caminho_log_ewf = f"{caminho_destino}.ewf.log"

    # ---> MELHORIA AV-FRIENDLY: CAPTURA DO TERMINAL E RUNNER EM %TEMP% (ASCII/UUID) <---
    # Ficar em %TEMP% com nome UUID evita colchetes '[', ']' do destino no Tee-Object e evita MAX_PATH.
    token_temp = uuid.uuid4().hex
    pasta_temp = tempfile.gettempdir()
    caminho_log_temp = os.path.join(pasta_temp, f"ers_ewf_console_{token_temp}.txt")
    caminho_script_ps1 = os.path.join(pasta_temp, f"ers_ewf_runner_{token_temp}.ps1")

    conteudo_ps1 = _montar_script_ps1_ewfacquire(
        caminho_ewf=str(caminho_ewf_norm),
        caminho_destino=caminho_destino,
        caminho_log_ewf=caminho_log_ewf,
        caminho_log_temp=caminho_log_temp,
        device_path=device_path,
        metadados=metadados,
    )

    try:
        # utf-8-sig' força a gravação do BOM.
        # Isso garante que o PowerShell leia os acentos dos caminhos corretamente.
        with open(caminho_script_ps1, "w", encoding="utf-8-sig") as f_script:
            f_script.write(conteudo_ps1)
    except Exception as e:
        raise RuntimeError(f"Falha ao criar script temporário de extração: {e}")

    ps_cmd = _montar_comando_ps_uac_runner(caminho_script_ps1, elevar_uac=True)

    creationflags = 0x08000000 if os.name == 'nt' else 0

    erro_detalhado = ""
    foi_abortado = False
    sucesso_confirmado = False  # <--- NOVA TRAVA: Confirmação estrita de sucesso

    try:
        # CORREÇÃO 2: Usa Popen em vez de run para não bloquear o Python
        processo = subprocess.Popen(ps_cmd, creationflags=creationflags)

        # CORREÇÃO 3: O "Pulmão" da Interface. Mantém o PySide vivo e clicável.
        while processo.poll() is None:
            if on_tick is not None:
                on_tick()
            time.sleep(0.1)  # Pausa rápida para não fritar o processador (CPU)

        # Tenta ler o arquivo temporário de log do console para exibir ao perito caso o programa falhe
        if os.path.exists(caminho_log_temp):
            try:
                with open(caminho_log_temp, "rb") as f_temp:
                    raw_bytes = f_temp.read()
                    saida_texto = _decodificar_saida_powershell(raw_bytes)

                    linhas = [l.strip() for l in saida_texto.splitlines() if l.strip()]

                    # Procura a assinatura explícita de conclusão do ewfacquire nas últimas linhas
                    if any("SUCCESS" in l.upper() or "COMPLETED" in l.upper() for l in linhas[-15:]):
                        sucesso_confirmado = True

                    if linhas and any("Status: at" in l for l in linhas[-5:]):
                        foi_abortado = True

                    if linhas:
                        # Aumentamos para 10 linhas para garantir leitura total
                        erro_detalhado = "\n".join(linhas[-10:])
            except Exception:
                pass
    finally:
        for arq_tmp in (caminho_log_temp, caminho_script_ps1):
            if os.path.exists(arq_tmp):
                try:
                    os.remove(arq_tmp)
                except Exception:
                    pass

    # NOVA VALIDAÇÃO DE AÇO: Não confiamos apenas no returncode = 0.
    # Se retornou 0 mas o arquivo de log não registrou a palavra "SUCCESS", a janela foi morta prematuramente.
    if processo.returncode != 0 or not sucesso_confirmado:

        # Se foi abortado no meio da cópia OU se a janela foi fechada tão rápido que retornou 0 sem dar sucesso
        if foi_abortado or (processo.returncode == 0 and not sucesso_confirmado):
            raise RuntimeError(
                "❌ OPERAÇÃO CANCELADA OU INTERROMPIDA.\n"
                "A janela de extração foi fechada pelo usuário ou o processo foi interrompido antes da finalização completa da imagem."
            )
        else:
            msg_erro = f"Falha na extração ou processo abortado no UAC (Código de Retorno: {processo.returncode})."
            if erro_detalhado:
                msg_erro += f"\n\n--- ÚLTIMAS MENSAGENS DO EWFACQUIRE ---\n{erro_detalhado}"
            raise RuntimeError(msg_erro)

    return True
