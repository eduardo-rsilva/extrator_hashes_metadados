# -*- coding: utf-8 -*-
import hashlib
from types import MappingProxyType

HASHES_ARQUIVO_VAZIO = MappingProxyType({
    "CRC32": "00000000",
    "MD5": "D41D8CD98F00B204E9800998ECF8427E",
    "SHA-1": "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
    "SHA-256": "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
    "SHA-384": "38B060A751AC96384CD9327EB1B1E36A21FDB71114BE07434C0CC7BF63F6E1DA274EDEBFE76F65FBD51AD2F14898B95B",
    "SHA-512": "CF83E1357EEFB8BDF1542850D66D8007D620E4050B5715DC83F4A921D36CE9CE47D0D13C5D85F2B0FF8318D2877EEC2F63B931BD47417A81A538327AF927DA3E",
})


def detectar_arquivo_vazio(tamanho_bytes: int, resultados_hash: dict[str, str]) -> bool:
    """Retorna True somente se o arquivo tiver 0 bytes e ao menos um hash calculado
    coincidir com o digest canônico de arquivo vazio."""
    if tamanho_bytes != 0 or not resultados_hash:
        return False
    return any(
        resultados_hash.get(alg) == hash_esperado
        for alg, hash_esperado in HASHES_ARQUIVO_VAZIO.items()
    )


def parse_algos_csv(csv_text: str) -> list[str]:
    items = []
    for part in (csv_text or "").split(","):
        s = part.strip().upper()
        if s:
            items.append(s)
    return items


def init_hash_objects(algos: list[str]):
    h = {}
    if "CRC32" in algos:
        h["CRC32"] = 0
    if "MD5" in algos:
        h["MD5"] = hashlib.md5()
    if "SHA-1" in algos:
        h["SHA-1"] = hashlib.sha1()
    if "SHA-256" in algos:
        h["SHA-256"] = hashlib.sha256()
    if "SHA-384" in algos:
        h["SHA-384"] = hashlib.sha384()
    if "SHA-512" in algos:
        h["SHA-512"] = hashlib.sha512()
    return h


def finalize_hashes(hash_objs: dict):
    out = {}
    for k, v in hash_objs.items():
        if k == "CRC32":
            out["CRC32"] = f"{(v & 0xFFFFFFFF):08X}"
        else:
            out[k] = v.hexdigest().upper()
    return out
