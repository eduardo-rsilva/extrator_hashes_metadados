# -*- coding: utf-8 -*-
import os
import re
import shutil
import subprocess
import time

from ..caminhos import (
    obter_caminho_curto_dos,
    obter_caminho_ewfacquire,
    obter_caminho_ewfverify,
)
from .win32_raw import CloseHandle, device_get_length_bytes, open_device_readonly


def verificar_integridade_automatica(caminho_imagem_e01, hash_sha256_log, on_tick=None):
    """Roda o ewfverify em um terminal visível nativo e resolve o erro de UTF-16 do PowerShell."""
    caminho_ewfverify = obter_caminho_ewfverify()
    if not caminho_ewfverify:
        return False, "   ⚠️ Erro: O executável 'ewfverify.exe' não foi localizado. Validação automática pulada."

    caminho_ewfverify = obter_caminho_curto_dos(caminho_ewfverify)
    caminho_limpo = obter_caminho_curto_dos(caminho_imagem_e01)
    comando_str = f'"{caminho_ewfverify}" -d md5,sha256 "{caminho_limpo}"'

    # Arquivo temporário para guardar a saída do terminal
    caminho_log_temp = caminho_limpo + ".verify_temp.txt"

    # O Tee-Object joga a saída na tela do PowerShell e salva no arquivo simultaneamente
    comando_ps = f'& "{caminho_ewfverify}" -d md5,sha256 "{caminho_limpo}" | Tee-Object -FilePath "{caminho_log_temp}"'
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

        # Lê o log bruto em BYTES para remover os Null Bytes injetados pelo UTF-16 do PowerShell
        saida_terminal = ""
        if os.path.exists(caminho_log_temp):
            with open(caminho_log_temp, "rb") as f:
                raw_bytes = f.read()
                # Essa linha mágica conserta o Clipboard do Windows e o formato da string!
                saida_terminal = raw_bytes.replace(b'\x00', b'').decode('utf-8', errors='ignore')

            # Apaga o arquivo temporário silenciosamente
            try:
                os.remove(caminho_log_temp)
            except Exception:
                pass

        match = re.search(r"SHA256 hash calculated over data:\s+([a-fA-F0-9]{64})", saida_terminal, re.IGNORECASE)
        match_md5 = re.search(r"MD5 hash calculated over data:\s+([a-fA-F0-9]{32})", saida_terminal, re.IGNORECASE)

        if match:
            hash_recalculado = match.group(1).upper()
            hash_original = hash_sha256_log.upper()
            md5_recalc = match_md5.group(1).upper() if match_md5 else "N/A"

            if hash_recalculado == hash_original:
                return True, f"   ✅ INTEGRIDADE CONFIRMADA MATEMATICAMENTE VIA EWFVERIFIY\n   Comando executado: {comando_str}\n   MD5 Recalculado:     {md5_recalc}\n   SHA-256 Recalculado: {hash_recalculado}"
            else:
                return False, f"   ❌ ALERTA CRÍTICO: QUEBRA DE INTEGRIDADE!\n   Comando: {comando_str}\n   SHA-256 Original:    {hash_original}\n   SHA-256 Recalculado: {hash_recalculado}"
        else:
            return False, f"   ⚠️ Erro: Não foi possível localizar a linha do SHA-256.\n\n--- SAÍDA BRUTA DO EWFVERIFY ---\n{saida_terminal}\n--------------------------------"

    except Exception as e:
        return False, f"   ⚠️ Erro crítico na execução do ewfverify: {e}"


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
    caminho_destino = obter_caminho_curto_dos(caminho_destino)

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
            uso_destino = shutil.disk_usage(dir_destino)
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

    if caminho_destino.lower().endswith('.e01'):
        caminho_destino = caminho_destino[:-4]

    # CORREÇÃO 1: Normaliza o caminho para forçar o uso exclusivo de barras invertidas (\)
    # Isso evita o erro "\\?\D:\/" no C++ do ewfacquire
    caminho_destino = os.path.normpath(caminho_destino)
    caminho_ewf_norm = os.path.normpath(caminho_ewf)

    # Criamos o caminho do log baseado no caminho de destino
    caminho_log_ewf = f"{caminho_destino}.ewf.log"

    def higienizar_ewf(texto, max_len):
        """Limpa o texto para não quebrar a sintaxe da linha de comando do Windows e do ewfacquire."""
        if not texto: return ""

        # 1. Trunca o tamanho de acordo com o limite seguro passado para cada campo
        texto = texto[:max_len]

        # 2. Remove quebras de linha reais (o ewfacquire via CLI não lida bem com multiline)
        # Substituímos por um traço para manter legibilidade
        texto = texto.replace('\n', ' - ').replace('\r', '')

        # 3. Escapa aspas duplas (para não quebrar o envelopamento do argumento)
        texto = texto.replace('"', '\\"')

        # 4. Escapa aspas simples para o PowerShell
        texto = texto.replace("'", "''")

        # 5. Previne que uma barra invertida no final engula a aspa de fechamento do Windows
        if texto.endswith('\\'):
            texto += '\\'

        return texto

    def escapar_ps(texto):
        """Escapa aspas simples para inserção segura de caminhos de arquivo no PowerShell."""
        return texto.replace("'", "''")

    args = [
        "-u",
        "-c", "fast",
        "-t", f'"{caminho_destino}"',
        "-l", f'"{caminho_log_ewf}"',  # Ativa a gravação do log físico
        "-d", "sha256",  # -d (Digest) adiciona o SHA-256 ao lado do MD5 padrão
        "-w" # Preenche setores com erro de leitura com zeros (Zero-fill/wipe)
    ]

    # Define o tamanho máximo de cada fragmento (.e01, .e02) ---
    tamanho_split = metadados.get("split", "")
    if tamanho_split:
        args.extend(["-S", tamanho_split])
    # -------------------------------------------------------------------

    # Distribuímos limites seguros: 1500 para descrição (que é mais longa) e 255 para campos curtos.
    # Total máximo no pior cenário: ~2265 caracteres, muito seguro para o limite de 8191 do Windows.
    caso = higienizar_ewf(metadados.get("caso", "").strip(), 255)
    if caso: args.extend(["-C", f'"{caso}"'])

    descricao = higienizar_ewf(metadados.get("descricao", "").strip(), 1500)
    if descricao: args.extend(["-D", f'"{descricao}"'])

    laudo = higienizar_ewf(metadados.get("laudo", "").strip(), 255)
    if laudo: args.extend(["-E", f'"{laudo}"'])

    perito = higienizar_ewf(metadados.get("perito", "").strip(), 255)
    if perito: args.extend(["-e", f'"{perito}"'])

    args.append(device_path)

    args_str = " ".join(args)
    caminho_ewf_ps = escapar_ps(str(caminho_ewf_norm))

    # ---> MELHORIA AV-FRIENDLY: CAPTURA DO TERMINAL (TEXTO PURO) <---
    caminho_log_temp = f"{caminho_destino}.ewf_console.txt"
    caminho_log_temp_ps = escapar_ps(caminho_log_temp)

    # Cria um script .ps1 temporário em texto claro.
    # Isso permite que os Antivírus escaneiem a string exata, não acionando gatilhos heurísticos de ofuscação.
    caminho_script_ps1 = f"{caminho_destino}.ewf_runner.ps1"

    conteudo_ps1 = f"& '{caminho_ewf_ps}' {args_str} 2>&1 | Tee-Object -FilePath '{caminho_log_temp_ps}'; exit $LASTEXITCODE"

    try:
        # utf-8-sig' força a gravação do BOM.
        # Isso garante que o PowerShell leia os acentos dos caminhos corretamente.
        with open(caminho_script_ps1, "w", encoding="utf-8-sig") as f_script:
            f_script.write(conteudo_ps1)
    except Exception as e:
        raise RuntimeError(f"Falha ao criar script temporário de extração: {e}")

    caminho_script_ps1_ps = escapar_ps(caminho_script_ps1)

    # Passa os argumentos como um Array ( @() ).
    # O próprio PowerShell se encarrega de colocar as aspas certas caso a pasta tenha espaços.
    ps_cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-Command",
        f"$scriptPath = '{caminho_script_ps1_ps}'; "
        f"$argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Normal', '-File', $scriptPath); "
        f"try {{ $p = Start-Process -FilePath 'powershell' -ArgumentList $argList -Verb RunAs -Wait -PassThru -ErrorAction Stop; if ($null -ne $p) {{ exit $p.ExitCode }} else {{ exit 1 }} }} catch {{ exit 1 }}"
    ]

    creationflags = 0x08000000 if os.name == 'nt' else 0

    # CORREÇÃO 2: Usa Popen em vez de run para não bloquear o Python
    processo = subprocess.Popen(ps_cmd, creationflags=creationflags)

    # CORREÇÃO 3: O "Pulmão" da Interface. Mantém o PySide vivo e clicável.
    while processo.poll() is None:
        if on_tick is not None:
            on_tick()
        time.sleep(0.1)  # Pausa rápida para não fritar o processador (CPU)

    erro_detalhado = ""
    foi_abortado = False
    sucesso_confirmado = False  # <--- NOVA TRAVA: Confirmação estrita de sucesso

    # Tenta ler o arquivo temporário de log do console para exibir ao perito caso o programa falhe
    if os.path.exists(caminho_log_temp):
        try:
            with open(caminho_log_temp, "rb") as f_temp:
                raw_bytes = f_temp.read()
                saida_texto = raw_bytes.replace(b'\x00', b'').decode('utf-8', errors='ignore')

                linhas = [l.strip() for l in saida_texto.splitlines() if l.strip()]

                # Procura a assinatura explícita de conclusão do ewfacquire nas últimas linhas
                if any("SUCCESS" in l.upper() or "COMPLETED" in l.upper() for l in linhas[-15:]):
                    sucesso_confirmado = True

                if linhas and any("Status: at" in l for l in linhas[-5:]):
                    foi_abortado = True

                if linhas:
                    # Aumentamos para 10 linhas para garantir leitura total
                    erro_detalhado = "\n".join(linhas[-10:])
            os.remove(caminho_log_temp)
        except Exception:
            pass

    # Apaga o script .ps1 temporário
    if os.path.exists(caminho_script_ps1):
        try:
            os.remove(caminho_script_ps1)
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
