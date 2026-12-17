#!/usr/bin/env python3
# Upstream strips the AppImage variables (APPIMAGE, APPDIR, ARGV0, OWD) from the
# environment of the sidecar and of every process it spawns. anylinux.so only
# cleans LD_LIBRARY_PATH/LD_PRELOAD from external processes when APPDIR is set,
# so without this the host shell and tools run with the bundled libc and fail
# with GLIBC_PRIVATE errors. Keep APPDIR in both binaries.

import struct
import sys

FAKE = b"APPKEK"
ORDER = (b"APPIMAGE", b"APPDIR", b"ARGV0", b"OWD")
LENGTHS = tuple(len(name) for name in ORDER)

EM_X86_64 = 0x3E
EM_AARCH64 = 0xB7


def parse_sections(data):
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        sh_flags = struct.unpack_from("<Q", data, off + 8)[0]
        sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQ", data, off + 16)
        secs.append((sh_type, sh_flags, sh_addr, sh_offset, sh_size))
    return secs


def read_at(data, secs, vaddr, size):
    for sh_type, _, sh_addr, sh_offset, sh_size in secs:
        if sh_type == 1 and sh_addr <= vaddr < sh_addr + sh_size:
            off = sh_offset + (vaddr - sh_addr)
            return data[off:off + size]
    return b""


def string_kind(data, secs, vaddr, length):
    head = read_at(data, secs, vaddr, 8)
    for n, name in enumerate(ORDER):
        if len(name) == length and head.startswith(name):
            return n
    return None


def scan_x86_64(data, secs):
    refs = []
    for sh_type, sh_flags, sh_addr, sh_offset, sh_size in secs:
        if sh_type != 1 or not (sh_flags & 0x4):
            continue
        code = data[sh_offset:sh_offset + sh_size]
        for pos in range(len(code) - 24):
            if code[pos] not in range(0x40, 0x50):
                continue
            if code[pos + 1] != 0x8D or (code[pos + 2] & 0xC7) != 0x05:
                continue
            length = None
            length_off = None
            for step in range(pos + 7, pos + 20):
                if 0xB8 <= code[step] <= 0xBF:
                    imm = struct.unpack_from("<I", code, step + 1)[0]
                    if imm in LENGTHS:
                        length = imm
                        length_off = sh_offset + step + 1
                    break
            if length is None:
                continue
            disp = struct.unpack_from("<i", code, pos + 3)[0]
            vaddr = sh_addr + pos
            target = (vaddr + 7 + disp) & 0xFFFFFFFFFFFFFFFF
            kind = string_kind(data, secs, target, length)
            if kind is not None:
                refs.append({
                    "ar": "x86_64", "vaddr": vaddr, "off": sh_offset + pos,
                    "target": target, "kind": kind,
                    "length": length, "length_off": length_off,
                })
    return refs


def scan_aarch64(data, secs):
    refs = []
    for sh_type, sh_flags, sh_addr, sh_offset, sh_size in secs:
        if sh_type != 1 or not (sh_flags & 0x4):
            continue
        code = data[sh_offset:sh_offset + sh_size]
        words = struct.unpack(f"<{len(code) // 4}I", code[:len(code) // 4 * 4])
        for idx, insn in enumerate(words):
            if (insn & 0x9F000000) != 0x90000000:
                continue
            rd = insn & 0x1F
            immlo = (insn >> 29) & 3
            immhi = (insn >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            if idx + 1 >= len(words):
                continue
            add = words[idx + 1]
            if (add & 0xFFC00000) != 0x91000000 or ((add >> 5) & 0x1F) != rd:
                continue
            length = None
            length_off = None
            for j in range(idx + 2, min(idx + 5, len(words))):
                mov = words[j]
                if (mov & 0xFF800000) == 0x52800000:
                    imm16 = (mov >> 5) & 0xFFFF
                    if imm16 in LENGTHS:
                        length = imm16
                        length_off = sh_offset + j * 4
                    break
            if length is None:
                continue
            vaddr = sh_addr + idx * 4
            page = vaddr & ~0xFFF
            add_imm = (add >> 10) & 0xFFF
            target = page + (imm << 12) + add_imm
            kind = string_kind(data, secs, target, length)
            if kind is not None:
                refs.append({
                    "ar": "aarch64", "vaddr": vaddr, "off": sh_offset + idx * 4,
                    "add_off": sh_offset + (idx + 1) * 4,
                    "target": target, "kind": kind, "rd": rd,
                    "length": length, "length_off": length_off,
                })
    return refs


def set_length(buf, ref, length):
    if ref["ar"] == "x86_64":
        struct.pack_into("<I", buf, ref["length_off"], length)
    else:
        mov = struct.unpack_from("<I", buf, ref["length_off"])[0]
        mov = (mov & ~(0xFFFF << 5)) | (length << 5)
        struct.pack_into("<I", buf, ref["length_off"], mov)


def retarget(buf, ref, target, length):
    if ref["ar"] == "x86_64":
        new_disp = target - (ref["vaddr"] + 7)
        struct.pack_into("<i", buf, ref["off"] + 3, new_disp)
    else:
        vaddr = ref["vaddr"]
        rd = ref["rd"]
        page_delta = (target & ~0xFFF) - (vaddr & ~0xFFF)
        imm = page_delta >> 12
        immlo = imm & 3
        immhi = (imm >> 2) & 0x7FFFF
        adrp = 0x90000000 | (immlo << 29) | (immhi << 5) | rd
        add_imm = target & 0xFFF
        add = 0x91000000 | (add_imm << 10) | (rd << 5) | rd
        struct.pack_into("<I", buf, ref["off"], adrp)
        struct.pack_into("<I", buf, ref["add_off"], add)
    set_length(buf, ref, length)


def patch_desktop(data, path):
    secs = parse_sections(data)
    machine = struct.unpack_from("<H", data, 0x12)[0]
    if machine == EM_X86_64:
        refs = scan_x86_64(data, secs)
    elif machine == EM_AARCH64:
        refs = scan_aarch64(data, secs)
    else:
        sys.exit(f"{path}: unsupported ELF machine {machine:#x}")
    refs.sort(key=lambda r: r["vaddr"])
    patched = 0
    i = 0
    while i + 3 < len(refs):
        group = refs[i:i + 4]
        if (
            [r["kind"] for r in group] == [0, 1, 2, 3]
            and group[0]["vaddr"] < group[1]["vaddr"] < group[2]["vaddr"] < group[3]["vaddr"]
            and group[3]["vaddr"] - group[0]["vaddr"] < 0x300
        ):
            # Point the APPDIR entry at the ARGV0 string with its length, so
            # the removal list has ARGV0 twice and no APPDIR.
            retarget(data, group[1], group[2]["target"], LENGTHS[2])
            patched += 1
            i += 4
        else:
            i += 1
    if patched == 0:
        sys.exit(f"{path}: APPIMAGE_ENV patch sites not found")
    print(f"{path}: patched {patched} APPIMAGE_ENV site(s)")


def patch_cli(data, path):
    count = data.count(b"APPDIR")
    if count == 0:
        sys.exit(f"{path}: APPDIR string not found")
    print(f"{path}: patched {count} APPDIR string(s)")
    return data.replace(b"APPDIR", FAKE)


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: patch-appimage-env.py DESKTOP_BINARY CLI_BINARY")
    desktop, cli = sys.argv[1], sys.argv[2]

    data = bytearray(open(desktop, "rb").read())
    patch_desktop(data, desktop)
    open(desktop, "wb").write(data)

    data = open(cli, "rb").read()
    data = patch_cli(data, cli)
    open(cli, "wb").write(data)


if __name__ == "__main__":
    main()
