"""Inspect ELF metadata and imports without loading native code."""
import hashlib
import io
import zipfile
from elftools.elf.elffile import ELFFile

SUSPICIOUS_IMPORTS = {"ptrace", "system", "execve", "popen", "dlopen", "dlsym", "mprotect", "connect", "send", "recv"}


def inspect_native(path: str):
    libraries, gaps = [], []
    total = 0
    with zipfile.ZipFile(path) as archive:
        entries = sorted((item for item in archive.infolist() if item.filename.startswith("lib/") and item.filename.endswith(".so")), key=lambda x: x.filename)
        for item in entries[:40]:
            if item.file_size > 20 * 1024 * 1024 or total + item.file_size > 80 * 1024 * 1024:
                gaps.append("Native library byte budget reached")
                break
            total += item.file_size
            try:
                raw = archive.read(item)
                elf = ELFFile(io.BytesIO(raw))
                symbols = set()
                section = elf.get_section_by_name(".dynsym")
                if section:
                    for symbol in section.iter_symbols():
                        if symbol["st_shndx"] == "SHN_UNDEF" and symbol.name:
                            symbols.add(symbol.name)
                libraries.append({"path": item.filename, "sha256": hashlib.sha256(raw).hexdigest(),
                                  "bytes": len(raw), "machine": str(elf["e_machine"]), "bits": elf.elfclass,
                                  "imports": sorted(symbols)[:300],
                                  "suspicious_imports": sorted(symbols & SUSPICIOUS_IMPORTS),
                                  "source": {"file": item.filename, "sha256": hashlib.sha256(raw).hexdigest()}})
            except Exception:
                gaps.append(f"Could not parse ELF metadata for {item.filename[:150]}")
        if len(entries) > 40:
            gaps.append("Native library count budget reached")
    return libraries, list(dict.fromkeys(gaps))
