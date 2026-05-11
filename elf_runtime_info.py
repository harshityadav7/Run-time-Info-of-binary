# ELF Runtime Info Extractor
#!/usr/bin/env python3
"""
elf_runtime_info.py

Extract useful runtime and reversing information from ELF binaries.

Features:
- Architecture detection
- Endianness detection
- ELF class (32/64 bit)
- PIE detection
- NX detection
- RELRO detection
- Stripped / non-stripped detection
- Entry point
- Program headers
- LOAD segment runtime mappings
- Runtime base calculations
- File offset <-> virtual address conversion
- Dynamic libraries
- Exported/imported symbols

Useful for:
- Firmware reversing
- AFL++ / QEMU fuzzing
- Runtime rebasing
- Ghidra/IDA analysis
- Binary triage

Requirements:
    Linux binutils (readelf)

Usage:
    python3 elf_runtime_info.py --binary ./uhttpd

    python3 elf_runtime_info.py -b ./uhttpd
"""

import argparse
import os
import struct
import subprocess
import sys


# ============================================================
# Helpers
# ============================================================


def run_cmd(cmd):
    try:
        return subprocess.check_output(
            cmd,
            stderr=subprocess.DEVNULL
        ).decode(errors="ignore")
    except Exception:
        return ""


# ============================================================
# ELF Header Parsing
# ============================================================


def parse_elf_header(data):

    if data[:4] != b'\x7fELF':
        raise Exception("Not an ELF file")

    ei_class = data[4]
    ei_data = data[5]

    is_64 = (ei_class == 2)
    big_endian = (ei_data == 2)

    endian = ">" if big_endian else "<"

    if is_64:
        e_entry = struct.unpack_from(endian + "Q", data, 0x18)[0]
        e_phoff = struct.unpack_from(endian + "Q", data, 0x20)[0]
        e_phentsize = struct.unpack_from(endian + "H", data, 0x36)[0]
        e_phnum = struct.unpack_from(endian + "H", data, 0x38)[0]
    else:
        e_entry = struct.unpack_from(endian + "I", data, 0x18)[0]
        e_phoff = struct.unpack_from(endian + "I", data, 0x1C)[0]
        e_phentsize = struct.unpack_from(endian + "H", data, 0x2A)[0]
        e_phnum = struct.unpack_from(endian + "H", data, 0x2C)[0]

    return {
        "is_64": is_64,
        "big_endian": big_endian,
        "endian": endian,
        "entry": e_entry,
        "phoff": e_phoff,
        "phentsize": e_phentsize,
        "phnum": e_phnum
    }


# ============================================================
# Program Header Parsing
# ============================================================


def parse_program_headers(data, hdr):

    segments = []

    endian = hdr["endian"]
    is_64 = hdr["is_64"]

    for i in range(hdr["phnum"]):

        off = hdr["phoff"] + (i * hdr["phentsize"])

        if is_64:
            p_type = struct.unpack_from(endian + "I", data, off)[0]
            p_flags = struct.unpack_from(endian + "I", data, off + 4)[0]
            p_offset = struct.unpack_from(endian + "Q", data, off + 8)[0]
            p_vaddr = struct.unpack_from(endian + "Q", data, off + 16)[0]
            p_filesz = struct.unpack_from(endian + "Q", data, off + 32)[0]
            p_memsz = struct.unpack_from(endian + "Q", data, off + 40)[0]
        else:
            p_type = struct.unpack_from(endian + "I", data, off)[0]
            p_offset = struct.unpack_from(endian + "I", data, off + 4)[0]
            p_vaddr = struct.unpack_from(endian + "I", data, off + 8)[0]
            p_filesz = struct.unpack_from(endian + "I", data, off + 16)[0]
            p_memsz = struct.unpack_from(endian + "I", data, off + 20)[0]
            p_flags = struct.unpack_from(endian + "I", data, off + 24)[0]

        segments.append({
            "type": p_type,
            "offset": p_offset,
            "vaddr": p_vaddr,
            "filesz": p_filesz,
            "memsz": p_memsz,
            "flags": p_flags
        })

    return segments


# ============================================================
# ELF Security Features
# ============================================================


def detect_nx(binary):

    out = run_cmd(["readelf", "-W", "-l", binary])

    if "GNU_STACK" in out:
        for line in out.splitlines():
            if "GNU_STACK" in line:
                if "RWE" in line:
                    return "Disabled"
                return "Enabled"

    return "Unknown"



def detect_pie(binary):

    out = run_cmd(["readelf", "-h", binary])

    if "DYN (Position-Independent Executable file)" in out:
        return "Enabled"

    return "Disabled"



def detect_relro(binary):

    out = run_cmd(["readelf", "-W", "-l", binary])

    if "GNU_RELRO" not in out:
        return "Disabled"

    dyn = run_cmd(["readelf", "-d", binary])

    if "BIND_NOW" in dyn:
        return "Full"

    return "Partial"



def detect_stripped(binary):

    out = run_cmd(["readelf", "-Ws", binary])

    if " FUNC " in out:
        return "No"

    return "Yes"


# ============================================================
# Runtime Address Helpers
# ============================================================


def vaddr_to_offset(vaddr, segments):

    for seg in segments:

        start = seg["vaddr"]
        end = start + seg["filesz"]

        if start <= vaddr < end:
            return seg["offset"] + (vaddr - start)

    return None



def offset_to_vaddr(offset, segments):

    for seg in segments:

        start = seg["offset"]
        end = start + seg["filesz"]

        if start <= offset < end:
            return seg["vaddr"] + (offset - start)

    return None


# ============================================================
# Main
# ============================================================


def main():

    parser = argparse.ArgumentParser(
        description="ELF runtime info extractor"
    )

    parser.add_argument(
        "--binary",
        "-b",
        required=True,
        help="Path to ELF binary"
    )

    parser.add_argument(
        "--vaddr",
        help="Convert virtual address -> file offset"
    )

    parser.add_argument(
        "--offset",
        help="Convert file offset -> virtual address"
    )

    args = parser.parse_args()

    with open(args.binary, "rb") as f:
        data = f.read()

    hdr = parse_elf_header(data)
    segs = parse_program_headers(data, hdr)

    # ========================================================
    # Basic Info
    # ========================================================

    print("=" * 60)
    print("ELF BASIC INFO")
    print("=" * 60)

    print("File           :", args.binary)
    print("Size           :", os.path.getsize(args.binary), "bytes")
    print("Architecture   :", "64-bit" if hdr["is_64"] else "32-bit")
    print("Endianness     :", "Big" if hdr["big_endian"] else "Little")
    print("Entry Point    : 0x%x" % hdr["entry"])

    # ========================================================
    # readelf machine type
    # ========================================================

    hdr_out = run_cmd(["readelf", "-h", args.binary])

    machine = "Unknown"

    for line in hdr_out.splitlines():
        if "Machine:" in line:
            machine = line.split(":", 1)[1].strip()
            break

    print("Machine        :", machine)

    # ========================================================
    # Security Features
    # ========================================================

    print("\n" + "=" * 60)
    print("SECURITY FEATURES")
    print("=" * 60)

    print("PIE            :", detect_pie(args.binary))
    print("NX             :", detect_nx(args.binary))
    print("RELRO          :", detect_relro(args.binary))
    print("Stripped       :", detect_stripped(args.binary))

    # ========================================================
    # LOAD Segments
    # ========================================================

    print("\n" + "=" * 60)
    print("LOAD SEGMENTS")
    print("=" * 60)

    for idx, seg in enumerate(segs):

        if seg["type"] != 1:
            continue

        perms = ""

        perms += "R" if seg["flags"] & 4 else "-"
        perms += "W" if seg["flags"] & 2 else "-"
        perms += "X" if seg["flags"] & 1 else "-"

        print("\n[SEGMENT %d]" % idx)
        print("  File Offset : 0x%x" % seg["offset"])
        print("  Virtual Addr: 0x%x" % seg["vaddr"])
        print("  File Size   : 0x%x" % seg["filesz"])
        print("  Mem Size    : 0x%x" % seg["memsz"])
        print("  Permissions :", perms)

    # ========================================================
    # Runtime Conversion
    # ========================================================

    if args.vaddr:

        vaddr = int(args.vaddr, 16)

        off = vaddr_to_offset(vaddr, segs)

        print("\n" + "=" * 60)
        print("VADDR -> FILE OFFSET")
        print("=" * 60)

        if off is None:
            print("Address not inside LOAD segments")
        else:
            print("0x%x -> 0x%x" % (vaddr, off))

    if args.offset:

        off = int(args.offset, 16)

        vaddr = offset_to_vaddr(off, segs)

        print("\n" + "=" * 60)
        print("FILE OFFSET -> VADDR")
        print("=" * 60)

        if vaddr is None:
            print("Offset not inside LOAD segments")
        else:
            print("0x%x -> 0x%x" % (off, vaddr))

    # ========================================================
    # Shared Libraries
    # ========================================================

    print("\n" + "=" * 60)
    print("SHARED LIBRARIES")
    print("=" * 60)

    dyn = run_cmd(["readelf", "-d", args.binary])

    found = False

    for line in dyn.splitlines():
        if "Shared library:" in line:
            found = True
            print(line.strip())

    if not found:
        print("No dynamic libraries found")


if __name__ == "__main__":
    main()

