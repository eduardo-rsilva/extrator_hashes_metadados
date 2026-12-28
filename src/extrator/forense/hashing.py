# -*- coding: utf-8 -*-
import hashlib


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
