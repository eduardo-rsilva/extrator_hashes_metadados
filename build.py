import subprocess
import shutil
import os
import sys
import hashlib
from pathlib import Path

from src.extrator_hashes_metadados import VERSAO_APP
from src.extrator.auditoria_fonte import (
    calcular_manifesto_fontes,
    gerar_zip_auditoria_fontes,
)

# ===== ANTES DE COMPILAR O EXECUTÁVEL =====
# 1) descompactar exiftool-13.59_64.zip dentro de src/

# 2) renomear o arquivo exiftool-13.59_64/exiftool(-k).exe como exiftool-13.59_64/exiftool.exe

# 3) rodar no terminal: compilar.bat

# ===== GERAÇÃO DO HASH DO CÓDIGO FONTE (MANIFESTO DETERMINÍSTICO) =====
src_dir = Path("src")
source_hash, hashes_arquivos_fonte, _, _ = calcular_manifesto_fontes(src_dir)

hash_module = os.path.join("src", "hash_fonte.py")
with open(hash_module, "w", encoding="utf-8", newline="\n") as f:
    f.write("# Arquivo gerado automaticamente durante a compilação.\n")
    f.write("# HASH_DO_CODIGO_FONTE corresponde ao SHA-256 do arquivo manifesto_fontes.sha256.\n")
    f.write(f'HASH_DO_CODIGO_FONTE = "{source_hash}"\n\n')
    f.write("HASHES_ARQUIVOS_FONTE = {\n")
    for rel_path, file_hash in hashes_arquivos_fonte.items():
        f.write(f'    "{rel_path}": "{file_hash}",\n')
    f.write("}\n")

print(f"Hash raiz do manifesto de código fonte ({len(hashes_arquivos_fonte)} arquivos .py): {source_hash}")
print(f"Arquivo {hash_module} gerado.")

# ===== COMPILAÇÃO COM NUITKA =====
nuitka_command = [
    sys.executable, "-m", "nuitka",
    "--output-dir=src",
    "--standalone",
    "--windows-console-mode=disable",
    "--enable-plugin=pyside6",
    "--enable-plugin=anti-bloat",
    "--windows-icon-from-ico=src/app.ico",
    # --- NOVAS FLAGS: COMPILADOR E METADADOS ANTI-FALSO POSITIVO ---
    "--msvc=latest",
    "--windows-company-name=ERS-IC/SP-NIC",
    "--windows-product-name=Extrator de Hashes e Metadados",
    "--windows-file-description=Ferramenta Forense de Extracao de Metadados",
    f"--windows-product-version={VERSAO_APP}.0",
    f"--windows-file-version={VERSAO_APP}.0",
    # ---------------------------------------------------------------
    "--include-data-files=src/app.ico=app.ico",
    # Inclui também o arquivo com o hash para auditoria
    "--include-data-files=src/hash_fonte.py=hash_fonte.py",

    # Pacote modular do aplicativo
    "--include-package=extrator",

    # Bibliotecas de extração primárias
    "--include-package=PIL",
    "--include-package=cv2",
    "--include-package=pypdf",
    "--include-package=olefile",
    "--include-package=LnkParse3",
    "--include-package=pefile",
    "--include-package=tinytag",
    "--include-package=pymediainfo",
    "--include-package=magic",

    # Bibliotecas de e-mail e as suas subdependências frágeis ao Nuitka
    "--include-package=extract_msg",
    "--include-package=bs4",
    "--include-package=tzdata",

    # Utilitários
    "--include-package=yaml",
    "--include-package=cryptography",

    "src/extrator_hashes_metadados.py"
]

print("Iniciando compilação com Nuitka...")
subprocess.run(nuitka_command, check=True)
print("Compilação concluída!")

# ===== CÓPIA DA PASTA DO EXIFTOOL =====
origem_exiftool = "src/exiftool-13.59_64"
destino_exiftool = os.path.join("src", "extrator_hashes_metadados.dist", "exiftool-13.59_64")

print(f"Copiando {origem_exiftool} para {destino_exiftool}...")
if os.path.exists(destino_exiftool):
    shutil.rmtree(destino_exiftool)
shutil.copytree(origem_exiftool, destino_exiftool)

# ===== CÓPIA DA PASTA DO EWF =====
origem_ewf = "src/ewf"
destino_ewf = os.path.join("src", "extrator_hashes_metadados.dist", "ewf")

print(f"Copiando {origem_ewf} para {destino_ewf}...")
if os.path.exists(destino_ewf):
    shutil.rmtree(destino_ewf)
shutil.copytree(origem_ewf, destino_ewf)

# ===== CÓPIA DA PASTA DO MAGIC =====
origem_magic = os.path.join("src", "magic")
destino_magic = os.path.join("src", "extrator_hashes_metadados.dist", "magic")

print(f"Copiando {origem_magic} para {destino_magic}...")
if os.path.exists(destino_magic):
    shutil.rmtree(destino_magic)
shutil.copytree(origem_magic, destino_magic)

print("Build finalizado com sucesso! A pasta 'extrator_hashes_metadados.dist' está pronta.")

dist_dir = os.path.join("src", "extrator_hashes_metadados.dist")

# ===== GERAÇÃO DO ZIP DE AUDITORIA DO CÓDIGO FONTE NA PASTA .dist =====
zip_auditoria_dist = Path(dist_dir) / "codigo_fonte_auditoria.zip"
print(f"Gerando pacote de auditoria do código fonte em {zip_auditoria_dist}...")
hash_raiz_zip, _ = gerar_zip_auditoria_fontes(src_dir, zip_auditoria_dist, VERSAO_APP)
assert hash_raiz_zip == source_hash, (
    "Divergência de integridade durante o build: o código-fonte foi alterado após a "
    f"geração de src/hash_fonte.py (esperado={source_hash}, obtido={hash_raiz_zip})."
)
print(f"Pacote de auditoria validado (SHA-256 do manifesto: {hash_raiz_zip}).")

print("Gerando registro de integridade da pasta .dist (Hashes)...")

manifesto_path = os.path.join("src", "hashes_lancamento.sha256")

with open(manifesto_path, "w", encoding="utf-8", newline="\n") as f_out:
    # Adiciona primeiro os metadados principais
    f_out.write(f"# Hash do Codigo Fonte (.py): {source_hash}\n")
    f_out.write("# Gerado apos compilacao Nuitka (Standalone)\n\n")

    # Percorre todos os arquivos da pasta .dist em ordem determinística (incluindo o .exe e DLLs)
    for root, dirs, files in os.walk(dist_dir):
        dirs.sort()
        for file in sorted(files):
            if file == "hashes_lancamento.sha256" and os.path.abspath(root) == os.path.abspath(dist_dir):
                continue
            filepath = os.path.join(root, file)
            # Lê cada arquivo e gera o hash
            with open(filepath, "rb") as f_in:
                file_hash = hashlib.sha256(f_in.read()).hexdigest().upper()

            # Caminho relativo à raiz do pacote extraído (dist_dir) em formato POSIX '/'
            # para permitir verificação direta via sha256sum -c hashes_lancamento.sha256
            rel_path = os.path.relpath(filepath, dist_dir).replace("\\", "/")
            f_out.write(f"{file_hash} *{rel_path}\n")

print(f"Manifesto de integridade gerado em: {manifesto_path}")
print("Forneça este arquivo junto com a pasta .dist para auditoria.")

# ===== EMPACOTAMENTO FINAL (ZIP) =====
print("\nEmpacotando arquivos de lançamento (ZIP)...")

# Cria o diretório 'exe' se não existir (no mesmo nível de 'src')
exe_dir = "exe"
os.makedirs(exe_dir, exist_ok=True)

# Define o nome e o caminho do arquivo .zip (sem a extensão, pois o shutil.make_archive adiciona)
nome_zip_base = f"Extrator_ERS-IC-SP-NIC_v{VERSAO_APP}"
caminho_zip_base = os.path.join(exe_dir, nome_zip_base)

# Copia o manifesto para dentro da pasta .dist temporariamente para que ele fique na raiz do ZIP
manifesto_temp_path = os.path.join(dist_dir, "hashes_lancamento.sha256")
shutil.copy2(manifesto_path, manifesto_temp_path)

try:
    # Cria o arquivo ZIP contendo a pasta .dist e o manifesto
    zip_gerado = shutil.make_archive(
        base_name=caminho_zip_base,
        format='zip',
        root_dir=dist_dir
    )
    print(f"\n[SUCESSO] Pacote final gerado em: {zip_gerado}")
except Exception as e:
    print(f"\n[ERRO] Ocorreu um problema ao compactar o arquivo ZIP. Detalhes: {e}")
finally:
    # Limpeza: remove o manifesto temporário da pasta .dist para mantê-la limpa
    if os.path.exists(manifesto_temp_path):
        os.remove(manifesto_temp_path)