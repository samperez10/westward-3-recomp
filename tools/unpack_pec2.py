#!/usr/bin/env python3
"""Deterministic PECompact2 (PEC2) Unicorn unpacker & PE32 rebuilder for Westward III: Gold Rush.

Emulates the PECompact2 stub of retail `Westward_III .exe` cleanly (including its
intentional null-write SEH handler at 0x01014938 and dynamic import loader),
captures the real OEP and every resolved IAT slot, reconstructs an untruncated
PE32 with clean section boundaries and a valid Import Directory, and emits:
  - <out>                      Unpacked PE32 (default: work/Westward_III_unpacked.exe)
  - work/unpack_report.json    Unpacked SHA-256, OEP, section layout, Gate 0 checks
  - work/static_imports.json   Full static import table (+ optional diff vs runtime)
  - work/dynamic_imports.json  Dynamic GL/AL/Win32 API strings & opengl2d3d exports

Usage:
    python3 tools/unpack_pec2.py "/path/to/Westward_III .exe" -o work/Westward_III_unpacked.exe
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from collections import defaultdict
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MODE_32,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn.x86_const import (
    UC_X86_REG_CS,
    UC_X86_REG_DS,
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_EIP,
    UC_X86_REG_ES,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
    UC_X86_REG_FS,
    UC_X86_REG_GDTR,
    UC_X86_REG_SS,
)

EXPECTED_PACKED_SHA256 = "2f9ddd29b9b7907ffabeea3b511ac52deb5f852e80f1d1cd95d2cb4e751c389e"

# Synthetic memory map
STACK_BASE = 0x00180000
STACK_SIZE = 0x00080000
STACK_INIT_ESP = 0x001FF000

HEAP_BASE = 0x10000000
HEAP_MAX = 0x30000000

THUNK_BASE = 0x70000000
THUNK_SIZE = 0x00100000
SEH_RET_SENTINEL = THUNK_BASE + 0x00F0
STUB_LOADLIBRARYA = THUNK_BASE + 0x0100
STUB_GETPROCADDRESS = THUNK_BASE + 0x0110
STUB_VIRTUALALLOC = THUNK_BASE + 0x0120
STUB_VIRTUALFREE = THUNK_BASE + 0x0130
STUB_VIRTUALPROTECT = THUNK_BASE + 0x0140
STUB_GETMODULEHANDLEA = THUNK_BASE + 0x0150
DYN_THUNK_START = 0x7F110000  # collision-free dynamic IAT thunk base

PEB_BASE = 0x7FFDE000
TEB_BASE = 0x7FFDF000
GDT_BASE = 0x7FFE0000

API_NAME_RE = re.compile(r"^(?:gl|wgl|glu|al|alc|alut)[A-Z][A-Za-z0-9_]{2,}$")
EXPECTED_ENGINE_STRINGS = (
    b"Torque",
    b"OpenGL",
    b"OpenAL",
    b"glBegin",
    b"alSourcePlay",
    b"setModZipExt",
    b"SLShopOnline",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def make_gdt_entry(base: int, limit: int, access: int, flags: int) -> bytes:
    """Build an 8-byte x86 protected-mode segment descriptor."""
    if limit > 0xFFFFF:
        limit >>= 12
        flags |= 0x8  # 4 KiB granularity
    limit_low = limit & 0xFFFF
    base_low = base & 0xFFFF
    base_mid = (base >> 16) & 0xFF
    gran = ((limit >> 16) & 0x0F) | ((flags & 0x0F) << 4)
    base_high = (base >> 24) & 0xFF
    return struct.pack("<HHBBBB", limit_low, base_low, base_mid, access, gran, base_high)


def read_cstr(mu: Uc, va: int, max_len: int = 260) -> str:
    out = bytearray()
    for i in range(max_len):
        b = mu.mem_read(va + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode("latin1")


def rd32(mu: Uc, va: int) -> int:
    return struct.unpack("<I", mu.mem_read(va, 4))[0]


def wr32(mu: Uc, va: int, val: int) -> None:
    mu.mem_write(va, struct.pack("<I", val & 0xFFFFFFFF))


class Pec2Unpacker:
    def __init__(self, pe: pefile.PE, raw_bytes: bytes) -> None:
        self.pe = pe
        self.raw_bytes = raw_bytes
        self.image_base = pe.OPTIONAL_HEADER.ImageBase
        self.size_of_image = align_up(pe.OPTIONAL_HEADER.SizeOfImage, 0x1000)
        self.packed_oep = self.image_base + pe.OPTIONAL_HEADER.AddressOfEntryPoint

        # Find .text and .rsrc bounds in packed PE
        text_sec = pe.sections[0]
        self.text_lo = self.image_base + text_sec.VirtualAddress
        self.text_hi = self.text_lo + align_up(text_sec.Misc_VirtualSize, 0x1000)
        self.rsrc_sec = next(
            (s for s in pe.sections if s.Name.rstrip(b"\x00") == b".rsrc"),
            pe.sections[-1],
        )
        self.rsrc_lo = self.image_base + self.rsrc_sec.VirtualAddress
        self.rsrc_hi = self.rsrc_lo + align_up(self.rsrc_sec.Misc_VirtualSize, 0x1000)

        self.mu = Uc(UC_ARCH_X86, UC_MODE_32)
        self.next_heap = HEAP_BASE
        self.mapped_heap_end = HEAP_BASE
        self.next_hmod = 0x60000000
        self.dll_to_hmod: dict[str, int] = {}
        self.hmod_to_dll: dict[int, str] = {}
        self.next_thunk = DYN_THUNK_START
        self.sym_to_thunk: dict[tuple[str, str | int], int] = {}
        self.thunk_to_sym: dict[int, tuple[str, str | int]] = {}

        self.pending_seh: tuple[int, int] | None = None
        self.active_seh_ctx: int | None = None
        self.real_oep: int | None = None
        self.seh_count = 0
        self.valloc_count = 0
        self.vfree_count = 0

        self._setup_memory()

    def _setup_memory(self) -> None:
        mu = self.mu
        # 1. Map PE image
        mu.mem_map(self.image_base, self.size_of_image, UC_PROT_ALL)
        img = self.pe.get_memory_mapped_image()
        mu.mem_write(self.image_base, img)

        # 2. Stack, PEB, TEB, GDT, Thunk arena
        mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        mu.mem_map(PEB_BASE, 0x1000, UC_PROT_ALL)
        mu.mem_map(TEB_BASE, 0x1000, UC_PROT_ALL)
        mu.mem_map(GDT_BASE, 0x1000, UC_PROT_ALL)
        mu.mem_map(THUNK_BASE, THUNK_SIZE, UC_PROT_ALL)
        mu.mem_write(THUNK_BASE, b"\x90" * THUNK_SIZE)
        mu.mem_map(0x7F110000, 0x00010000, UC_PROT_ALL)
        mu.mem_write(0x7F110000, b"\x90" * 0x00010000)

        # Initialize TEB / PEB
        wr32(mu, TEB_BASE + 0x00, 0xFFFFFFFF)  # SEH chain end
        wr32(mu, TEB_BASE + 0x04, STACK_BASE + STACK_SIZE)
        wr32(mu, TEB_BASE + 0x08, STACK_BASE)
        wr32(mu, TEB_BASE + 0x18, TEB_BASE)
        wr32(mu, TEB_BASE + 0x30, PEB_BASE)
        wr32(mu, PEB_BASE + 0x08, self.image_base)

        # Initialize 32-bit GDT
        gdt = bytearray(8 * 8)
        gdt[8:16] = make_gdt_entry(0, 0xFFFFFFFF, 0x9A, 0xC)       # 0x08: flat 32-bit code
        gdt[16:24] = make_gdt_entry(0, 0xFFFFFFFF, 0x92, 0xC)      # 0x10: flat 32-bit data
        gdt[24:32] = make_gdt_entry(TEB_BASE, 0x0FFF, 0x92, 0x4)   # 0x18: FS -> TEB
        mu.mem_write(GDT_BASE, bytes(gdt))
        mu.reg_write(UC_X86_REG_GDTR, (0, GDT_BASE, len(gdt) - 1, 0))
        mu.reg_write(UC_X86_REG_CS, 0x08)
        mu.reg_write(UC_X86_REG_DS, 0x10)
        mu.reg_write(UC_X86_REG_ES, 0x10)
        mu.reg_write(UC_X86_REG_SS, 0x10)
        mu.reg_write(UC_X86_REG_FS, 0x18)
        mu.reg_write(UC_X86_REG_ESP, STACK_INIT_ESP)

        # Patch packed kernel32.dll IAT slots with our stubs
        builtin_stubs = {
            "LoadLibraryA": STUB_LOADLIBRARYA,
            "GetProcAddress": STUB_GETPROCADDRESS,
            "VirtualAlloc": STUB_VIRTUALALLOC,
            "VirtualFree": STUB_VIRTUALFREE,
            "VirtualProtect": STUB_VIRTUALPROTECT,
            "GetModuleHandleA": STUB_GETMODULEHANDLEA,
        }
        for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin1")
            for imp in entry.imports:
                if imp.name:
                    name = imp.name.decode("latin1")
                    if dll.lower() == "kernel32.dll" and name in builtin_stubs:
                        wr32(mu, imp.address, builtin_stubs[name])

        # Register hooks (restrict UC_HOOK_BLOCK strictly to .text so decompression in
        # VirtualAlloc/.rsrc runs at full native JIT speed without Python callbacks!)
        mu.hook_add(UC_HOOK_CODE, self._on_thunk_code, begin=THUNK_BASE, end=THUNK_BASE + THUNK_SIZE - 1)
        mu.hook_add(UC_HOOK_CODE, self._on_thunk_code, begin=0x7F110000, end=0x7F11FFFF)
        mu.hook_add(UC_HOOK_BLOCK, self._on_block, begin=self.text_lo, end=self.text_hi - 1)
        mu.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_READ_UNMAPPED, self._on_mem_unmapped)

    def _get_or_alloc_hmod(self, dll_name: str) -> int:
        key = dll_name.lower()
        if not key.endswith(".dll"):
            key += ".dll"
            canon = dll_name + ".dll"
        else:
            canon = dll_name
        if key not in self.dll_to_hmod:
            hmod = self.next_hmod
            self.next_hmod += 0x10000
            self.dll_to_hmod[key] = hmod
            self.hmod_to_dll[hmod] = canon
        return self.dll_to_hmod[key]

    def _get_or_alloc_thunk(self, dll_name: str, sym: str | int) -> int:
        key = (dll_name.lower(), sym)
        if key not in self.sym_to_thunk:
            t = self.next_thunk
            self.next_thunk += 4
            self.sym_to_thunk[key] = t
            self.thunk_to_sym[t] = (dll_name, sym)
        return self.sym_to_thunk[key]

    def _valloc(self, addr: int, size: int) -> int:
        sz = align_up(max(size, 0x1000), 0x1000)
        if addr != 0:
            # Specific address requested inside already-mapped image or heap
            aligned = addr & ~0xFFF
            if self.image_base <= aligned < self.image_base + self.size_of_image:
                return aligned
        out = self.next_heap
        end = out + sz
        if end > self.mapped_heap_end:
            map_sz = align_up(end - self.mapped_heap_end, 0x10000)
            self.mu.mem_map(self.mapped_heap_end, map_sz, UC_PROT_ALL)
            self.mapped_heap_end += map_sz
        self.next_heap = end
        self.valloc_count += 1
        return out

    def _ret_stdcall(self, n_args: int, retval: int) -> None:
        mu = self.mu
        esp = mu.reg_read(UC_X86_REG_ESP)
        ret_va = rd32(mu, esp)
        mu.reg_write(UC_X86_REG_EAX, retval & 0xFFFFFFFF)
        mu.reg_write(UC_X86_REG_ESP, esp + 4 + 4 * n_args)
        mu.reg_write(UC_X86_REG_EIP, ret_va)

    def _on_thunk_code(self, mu: Uc, addr: int, size: int, user_data: object) -> None:
        if addr == SEH_RET_SENTINEL:
            eax = mu.reg_read(UC_X86_REG_EAX)
            if eax != 0 or self.active_seh_ctx is None:
                raise RuntimeError(f"Unexpected SEH return EAX={eax:#x}")
            ctx = self.active_seh_ctx
            self.active_seh_ctx = None
            mu.reg_write(UC_X86_REG_EDI, rd32(mu, ctx + 0x9C))
            mu.reg_write(UC_X86_REG_ESI, rd32(mu, ctx + 0xA0))
            mu.reg_write(UC_X86_REG_EBX, rd32(mu, ctx + 0xA4))
            mu.reg_write(UC_X86_REG_EDX, rd32(mu, ctx + 0xA8))
            mu.reg_write(UC_X86_REG_ECX, rd32(mu, ctx + 0xAC))
            mu.reg_write(UC_X86_REG_EAX, rd32(mu, ctx + 0xB0))
            mu.reg_write(UC_X86_REG_EBP, rd32(mu, ctx + 0xB4))
            mu.reg_write(UC_X86_REG_EIP, rd32(mu, ctx + 0xB8))
            mu.reg_write(UC_X86_REG_EFLAGS, rd32(mu, ctx + 0xC0))
            mu.reg_write(UC_X86_REG_ESP, rd32(mu, ctx + 0xC4))
            return

        esp = mu.reg_read(UC_X86_REG_ESP)

        # Map dynamically resolved kernel32 stub calls back to builtin emulation
        target_api: str | None = None
        if addr == STUB_LOADLIBRARYA:
            target_api = "LoadLibraryA"
        elif addr == STUB_GETPROCADDRESS:
            target_api = "GetProcAddress"
        elif addr == STUB_VIRTUALALLOC:
            target_api = "VirtualAlloc"
        elif addr == STUB_VIRTUALFREE:
            target_api = "VirtualFree"
        elif addr == STUB_VIRTUALPROTECT:
            target_api = "VirtualProtect"
        elif addr == STUB_GETMODULEHANDLEA:
            target_api = "GetModuleHandleA"
        elif addr in self.thunk_to_sym:
            dll, sym = self.thunk_to_sym[addr]
            dll_low = dll.lower()
            if dll_low in ("kernel32.dll", "kernel32") and isinstance(sym, str):
                target_api = sym

        if target_api == "LoadLibraryA":
            name_ptr = rd32(mu, esp + 4)
            dll_name = read_cstr(mu, name_ptr)
            hmod = self._get_or_alloc_hmod(dll_name)
            self._ret_stdcall(1, hmod)
            return

        if target_api == "GetModuleHandleA":
            name_ptr = rd32(mu, esp + 4)
            if name_ptr == 0:
                self._ret_stdcall(1, self.image_base)
            else:
                dll_name = read_cstr(mu, name_ptr)
                self._ret_stdcall(1, self._get_or_alloc_hmod(dll_name))
            return

        if target_api == "GetProcAddress":
            hmod = rd32(mu, esp + 4)
            proc_arg = rd32(mu, esp + 8)
            dll_name = self.hmod_to_dll.get(hmod, "kernel32.dll")
            if proc_arg <= 0xFFFF:
                sym: str | int = int(proc_arg)
            else:
                sym = read_cstr(mu, proc_arg)
            thunk = self._get_or_alloc_thunk(dll_name, sym)
            self._ret_stdcall(2, thunk)
            return

        if target_api == "VirtualAlloc":
            lp_addr = rd32(mu, esp + 4)
            dw_size = rd32(mu, esp + 8)
            res = self._valloc(lp_addr, dw_size)
            self._ret_stdcall(4, res)
            return

        if target_api == "VirtualFree":
            self.vfree_count += 1
            self._ret_stdcall(3, 1)
            return

        if target_api == "VirtualProtect":
            old_prot_ptr = rd32(mu, esp + 16)
            if old_prot_ptr:
                wr32(mu, old_prot_ptr, 0x40)  # PAGE_EXECUTE_READWRITE
            self._ret_stdcall(4, 1)
            return

        info = self.thunk_to_sym.get(addr)
        ret_va = rd32(mu, esp)
        raise RuntimeError(
            f"Unhandled stub call at {addr:#010x} (info={info}, api={target_api}, ret={ret_va:#010x}, "
            f"resolved={len(self.thunk_to_sym)}, first10={list(self.thunk_to_sym.items())[:10]})"
        )

    def _on_mem_unmapped(self, mu: Uc, access: int, address: int, size: int, value: int, user_data: object) -> bool:
        eip = mu.reg_read(UC_X86_REG_EIP)
        if address < 0x10000:
            self.pending_seh = (eip, address)
            mu.emu_stop()
            return False
        raise RuntimeError(f"Unexpected unmapped memory access addr={address:#010x} at EIP={eip:#010x}")

    def _on_block(self, mu: Uc, addr: int, size: int, user_data: object) -> None:
        # Once imports have been resolved (>20 symbols), the very first jump back into
        # unpacked .text (including restored real OEP at 0x00718616) is the real OEP!
        if len(self.thunk_to_sym) > 20 and self.text_lo <= addr < self.text_hi:
            self.real_oep = addr
            mu.emu_stop()

    def _dispatch_seh(self, fault_eip: int) -> int:
        mu = self.mu
        self.seh_count += 1
        seh_reg = rd32(mu, TEB_BASE + 0x00)
        if seh_reg == 0xFFFFFFFF or seh_reg == 0:
            raise RuntimeError(f"Unhandled exception at {fault_eip:#010x} (empty SEH chain)")
        handler = rd32(mu, seh_reg + 4)

        esp = mu.reg_read(UC_X86_REG_ESP)
        # Allocate CONTEXT (0x2CC) + EXCEPTION_RECORD (0x50) + DispatcherContext (0x10)
        ctx = (esp - 0x300) & ~0xF
        exc = ctx - 0x60
        disp = exc - 0x20
        new_esp = disp - 0x20

        mu.mem_write(ctx, b"\x00" * 0x2CC)
        wr32(mu, ctx + 0x00, 0x0001003F)  # CONTEXT_FULL
        wr32(mu, ctx + 0x9C, mu.reg_read(UC_X86_REG_EDI))
        wr32(mu, ctx + 0xA0, mu.reg_read(UC_X86_REG_ESI))
        wr32(mu, ctx + 0xA4, mu.reg_read(UC_X86_REG_EBX))
        wr32(mu, ctx + 0xA8, mu.reg_read(UC_X86_REG_EDX))
        wr32(mu, ctx + 0xAC, mu.reg_read(UC_X86_REG_ECX))
        wr32(mu, ctx + 0xB0, mu.reg_read(UC_X86_REG_EAX))
        wr32(mu, ctx + 0xB4, mu.reg_read(UC_X86_REG_EBP))
        wr32(mu, ctx + 0xB8, fault_eip)
        wr32(mu, ctx + 0xC0, mu.reg_read(UC_X86_REG_EFLAGS))
        wr32(mu, ctx + 0xC4, esp)

        mu.mem_write(exc, b"\x00" * 0x50)
        wr32(mu, exc + 0x00, 0xC0000005)  # STATUS_ACCESS_VIOLATION
        wr32(mu, exc + 0x0C, fault_eip)   # ExceptionAddress

        # __cdecl SEH handler(ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext)
        wr32(mu, new_esp + 0x00, SEH_RET_SENTINEL)
        wr32(mu, new_esp + 0x04, exc)
        wr32(mu, new_esp + 0x08, seh_reg)
        wr32(mu, new_esp + 0x0C, ctx)
        wr32(mu, new_esp + 0x10, disp)

        self.active_seh_ctx = ctx
        mu.reg_write(UC_X86_REG_ESP, new_esp)
        return handler

    def run(self) -> tuple[int, bytes]:
        eip = self.packed_oep
        for _step in range(32):
            self.pending_seh = None
            try:
                self.mu.emu_start(eip, 0, timeout=180_000_000)
            except UcError as e:
                if self.pending_seh is None and self.real_oep is None:
                    cur_eip = self.mu.reg_read(UC_X86_REG_EIP)
                    raise RuntimeError(f"Unicorn error at EIP={cur_eip:#010x}: {e}") from e
            if self.real_oep is not None:
                break
            if self.pending_seh is not None:
                fault_eip, _fault_addr = self.pending_seh
                eip = self._dispatch_seh(fault_eip)
                continue
            cur_eip = self.mu.reg_read(UC_X86_REG_EIP)
            raise RuntimeError(f"Emulation stopped unexpectedly at EIP={cur_eip:#010x}")

        if self.real_oep is None:
            raise RuntimeError("Failed to reach real OEP")

        mem = bytes(self.mu.mem_read(self.image_base, self.size_of_image))
        return self.real_oep, mem


def find_iat_groups(
    mem: bytes,
    image_base: int,
    thunk_to_sym: dict[int, tuple[str, str | int]],
) -> list[tuple[int, str, list[tuple[int, str | int]]]]:
    """Scan unpacked image for the primary contiguous IAT cluster in .rdata."""
    slots: dict[int, tuple[str, str | int]] = {}
    for off in range(0x1000, len(mem) - 4, 4):
        val = struct.unpack_from("<I", mem, off)[0]
        if val in thunk_to_sym:
            slots[off] = thunk_to_sym[val]

    if not slots:
        raise RuntimeError("No IAT slots found in unpacked image!")

    ordered_rvas = sorted(slots)
    all_groups: list[tuple[int, str, list[tuple[int, str | int]]]] = []
    i = 0
    while i < len(ordered_rvas):
        start_rva = ordered_rvas[i]
        dll_name = slots[start_rva][0]
        entries: list[tuple[int, str | int]] = []
        rva = start_rva
        while rva in slots and slots[rva][0].lower() == dll_name.lower():
            entries.append((rva, slots[rva][1]))
            rva += 4
            i += 1
        all_groups.append((start_rva, dll_name, entries))

    # Cluster adjacent DLL groups (MSVC places all IAT arrays back-to-back with 4-byte null separators;
    # PECompact2 also leaves a shadow copy near .rsrc — keep the first/primary cluster in .rdata!)
    clusters: list[list[tuple[int, str, list[tuple[int, str | int]]]]] = []
    for g in all_groups:
        if not clusters:
            clusters.append([g])
        else:
            prev_start, _, prev_entries = clusters[-1][-1]
            prev_end = prev_start + 4 * len(prev_entries)
            if g[0] - prev_end <= 0x100:
                clusters[-1].append(g)
            else:
                clusters.append([g])

    # Pick the lowest-RVA cluster that holds the full import table (>= 50 slots)
    for cl in clusters:
        if sum(len(g[2]) for g in cl) >= 50:
            return cl
    return max(clusters, key=lambda cl: sum(len(g[2]) for g in cl))


def detect_section_boundaries(
    mem: bytes,
    image_base: int,
    iat_start_rva: int,
    rsrc_rva: int,
    rsrc_vsz: int,
) -> list[tuple[bytes, int, int, int]]:
    """Recover clean (.text, .rdata, .data, .rsrc) section boundaries from unpacked memory.

    MSVC PE32 layout puts `.text` starting at 0x1000 immediately followed on a 0x1000
    boundary by `.rdata` (whose very start IS the IAT!), followed by `.data`, followed by `.rsrc`.
    """
    # 1. `.rdata` starts at the page boundary of the first IAT entry (standard MSVC linker layout)
    rdata_rva = iat_start_rva & ~0xFFF
    text_rva = 0x1000
    text_vsz = rdata_rva - text_rva

    # 2. Find `.data` boundary between `.rdata` and `.rsrc`:
    # MSVC ALWAYS places RTTI TypeDescriptors (`.?AV` / `.?AU`) at the start of `.data`.
    td_rvas = [
        m.start() - 8
        for m in re.finditer(rb"\.\?A[VU][A-Za-z0-9_@]+@@\x00", mem[rdata_rva:rsrc_rva])
    ]
    if td_rvas:
        data_rva = (rdata_rva + min(td_rvas)) & ~0xFFF
    else:
        data_rva = align_up((rdata_rva + rsrc_rva) // 2, 0x1000)

    rdata_vsz = data_rva - rdata_rva
    data_vsz = rsrc_rva - data_rva

    return [
        (b".text", text_rva, text_vsz, 0x60000020),
        (b".rdata", rdata_rva, rdata_vsz, 0x40000040),
        (b".data", data_rva, data_vsz, 0xC0000040),
        (b".rsrc", rsrc_rva, rsrc_vsz, 0x40000040),
    ]


def build_idata_section(
    idata_rva: int,
    iat_groups: list[tuple[int, str, list[tuple[int, str | int]]]],
) -> tuple[bytes, int]:
    """Build a standard PE32 `.idata` section whose FirstThunks point to the original IAT RVAs."""
    n_desc = len(iat_groups) + 1  # null terminator descriptor
    desc_size = n_desc * 20

    # Layout inside .idata:
    # [0 .. desc_size): IMAGE_IMPORT_DESCRIPTOR array
    # Next: OriginalFirstThunk (ILT) arrays (4 bytes per entry + 4-byte null terminator)
    # Next: DLL name strings (NUL-terminated, 2-byte aligned)
    # Next: IMAGE_IMPORT_BY_NAME entries (u16 hint + ASCII name + NUL, 2-byte aligned)
    buf = bytearray(desc_size)

    ilt_rvas: list[int] = []
    ilt_offsets: list[int] = []
    for _start_rva, _dll, entries in iat_groups:
        while len(buf) % 4:
            buf.append(0)
        ilt_offsets.append(len(buf))
        ilt_rvas.append(idata_rva + len(buf))
        buf.extend(b"\x00" * (4 * (len(entries) + 1)))

    dll_name_rvas: list[int] = []
    for _start_rva, dll, _entries in iat_groups:
        dll_name_rvas.append(idata_rva + len(buf))
        buf.extend(dll.encode("latin1") + b"\x00")
        if len(buf) % 2:
            buf.append(0)

    for idx, (_start_rva, _dll, entries) in enumerate(iat_groups):
        ilt_off = ilt_offsets[idx]
        for j, (_slot_rva, sym) in enumerate(entries):
            if isinstance(sym, int):
                val = 0x80000000 | (sym & 0xFFFF)
            else:
                if len(buf) % 2:
                    buf.append(0)
                ibn_rva = idata_rva + len(buf)
                buf.extend(struct.pack("<H", 0))
                buf.extend(sym.encode("latin1") + b"\x00")
                val = ibn_rva
            struct.pack_into("<I", buf, ilt_off + j * 4, val)

    for idx, (start_rva, _dll, _entries) in enumerate(iat_groups):
        struct.pack_into(
            "<IIIII",
            buf,
            idx * 20,
            ilt_rvas[idx],       # OriginalFirstThunk
            0,                   # TimeDateStamp
            0,                   # ForwarderChain
            dll_name_rvas[idx],  # Name
            start_rva,           # FirstThunk (original IAT RVA in .rdata!)
        )

    return bytes(buf), desc_size


def rebuild_pe(
    orig_pe: pefile.PE,
    unpacked_mem: bytes,
    real_oep: int,
    iat_groups: list[tuple[int, str, list[tuple[int, str | int]]]],
) -> tuple[bytes, list[dict]]:
    """Reconstruct a clean, untruncated PE32 binary from the unpacked memory image."""
    image_base = orig_pe.OPTIONAL_HEADER.ImageBase
    sec_align = orig_pe.OPTIONAL_HEADER.SectionAlignment
    file_align = 0x200

    rsrc_sec = next(
        (s for s in orig_pe.sections if s.Name.rstrip(b"\x00") == b".rsrc"),
        orig_pe.sections[-1],
    )
    rsrc_rva = rsrc_sec.VirtualAddress
    rsrc_vsz = rsrc_sec.Misc_VirtualSize

    first_iat_rva = min(g[0] for g in iat_groups)
    base_sections = detect_section_boundaries(unpacked_mem, image_base, first_iat_rva, rsrc_rva, rsrc_vsz)

    # Also locate original TLS directory if any, and keep original Resource directory
    orig_rsrc_dir = orig_pe.OPTIONAL_HEADER.DATA_DIRECTORY[2]

    # Append .idata after .rsrc
    idata_rva = align_up(rsrc_rva + rsrc_vsz, sec_align)
    idata_bytes, import_dir_size = build_idata_section(idata_rva, iat_groups)
    idata_vsz = align_up(len(idata_bytes), sec_align)

    # Prepare clean headers copied from original PE headers (first 0x400 bytes)
    headers = bytearray(unpacked_mem[:0x400])
    e_lfanew = struct.unpack_from("<I", headers, 0x3C)[0]
    file_hdr_off = e_lfanew + 4
    opt_hdr_off = file_hdr_off + 20
    opt_hdr_size = struct.unpack_from("<H", headers, file_hdr_off + 16)[0]
    sec_table_off = opt_hdr_off + opt_hdr_size

    all_sections = list(base_sections) + [(b".idata", idata_rva, len(idata_bytes), 0xC0000040)]
    num_sections = len(all_sections)
    size_of_headers = align_up(sec_table_off + num_sections * 40, file_align)
    if len(headers) < size_of_headers:
        headers.extend(b"\x00" * (size_of_headers - len(headers)))
    else:
        headers = headers[:size_of_headers]

    # Update FileHeader
    struct.pack_into("<H", headers, file_hdr_off + 2, num_sections)

    # Compute section raw data & layout
    # Trim trailing zero pages ONLY for .data (BSS), keeping VirtualSize exact so SizeOfImage is untruncated!
    out_file = bytearray(headers)
    sec_info: list[dict] = []

    for idx, (name, rva, vsz, chars) in enumerate(all_sections):
        if name == b".idata":
            raw = idata_bytes
        else:
            raw = unpacked_mem[rva : rva + vsz]
            if name == b".data":
                # Preserve exact initialized tail, allow BSS beyond raw size
                trimmed = raw.rstrip(b"\x00")
                raw = trimmed if trimmed else b"\x00" * file_align
        raw_padded = raw + b"\x00" * (align_up(len(raw), file_align) - len(raw))
        raw_off = len(out_file)
        out_file.extend(raw_padded)

        sh_off = sec_table_off + idx * 40
        sh_name = name.ljust(8, b"\x00")[:8]
        struct.pack_into(
            "<8sIIIIIIHHI",
            out_file,
            sh_off,
            sh_name,
            vsz,
            rva,
            len(raw_padded),
            raw_off,
            0,
            0,
            0,
            0,
            chars,
        )
        sec_info.append(
            {
                "name": name.decode("latin1"),
                "va": f"0x{image_base + rva:08x}",
                "rva": f"0x{rva:08x}",
                "virtual_size": vsz,
                "raw_offset": f"0x{raw_off:08x}",
                "raw_size": len(raw_padded),
                "characteristics": f"0x{chars:08x}",
            }
        )

    size_of_image = align_up(idata_rva + idata_vsz, sec_align)

    # Patch OptionalHeader fields
    struct.pack_into("<I", out_file, opt_hdr_off + 16, real_oep - image_base)  # AddressOfEntryPoint
    struct.pack_into("<I", out_file, opt_hdr_off + 20, 0x1000)                 # BaseOfCode
    struct.pack_into("<I", out_file, opt_hdr_off + 24, base_sections[1][1])    # BaseOfData
    struct.pack_into("<I", out_file, opt_hdr_off + 36, file_align)             # FileAlignment
    struct.pack_into("<I", out_file, opt_hdr_off + 56, size_of_image)          # SizeOfImage
    struct.pack_into("<I", out_file, opt_hdr_off + 60, size_of_headers)        # SizeOfHeaders
    struct.pack_into("<I", out_file, opt_hdr_off + 64, 0)                      # CheckSum

    # Clear DataDirectories except Import [1], Resource [2], IAT [12]
    dd_off = opt_hdr_off + 96
    for i in range(16):
        struct.pack_into("<II", out_file, dd_off + i * 8, 0, 0)
    struct.pack_into("<II", out_file, dd_off + 1 * 8, idata_rva, import_dir_size)
    struct.pack_into("<II", out_file, dd_off + 2 * 8, orig_rsrc_dir.VirtualAddress, orig_rsrc_dir.Size)
    last_iat_end = max(g[0] + 4 * (len(g[2]) + 1) for g in iat_groups)
    struct.pack_into("<II", out_file, dd_off + 12 * 8, first_iat_rva, last_iat_end - first_iat_rva)

    return bytes(out_file), sec_info


def verify_and_census(
    unpacked_path: Path,
    retail_dir: Path,
    work_dir: Path,
    sec_info: list[dict],
    ww2_runtime_dir: Path | None,
) -> dict:
    """Run Gate 0 verification checks and emit static/dynamic import census JSONs."""
    pe = pefile.PE(str(unpacked_path))
    raw = unpacked_path.read_bytes()
    base = pe.OPTIONAL_HEADER.ImageBase
    oep_va = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint

    # 1. Disassemble OEP
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    oep_off = pe.get_offset_from_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    oep_insns = [f"{ins.address:#010x}: {ins.mnemonic} {ins.op_str}".strip() for ins in list(md.disasm(raw[oep_off : oep_off + 48], oep_va))[:10]]
    if not oep_insns:
        raise RuntimeError(f"Gate 0 FAIL: OEP {oep_va:#010x} failed to disassemble!")

    # 2. Verify expected engine strings in .rdata
    rdata_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".rdata"), None)
    if rdata_sec is None:
        raise RuntimeError("Gate 0 FAIL: missing .rdata section")
    rdata_bytes = rdata_sec.get_data()
    missing_strs = [s.decode("latin1") for s in EXPECTED_ENGINE_STRINGS if s not in rdata_bytes and s not in raw]
    if missing_strs:
        raise RuntimeError(f"Gate 0 FAIL: missing expected engine strings: {missing_strs}")

    # 3. Extract static imports from rebuilt DIRECTORY_ENTRY_IMPORT
    static_by_dll: dict[str, list[str]] = defaultdict(list)
    total_static = 0
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("latin1")
        for imp in entry.imports:
            sym = imp.name.decode("latin1") if imp.name else f"ord#{imp.ordinal}"
            static_by_dll[dll].append(sym)
            total_static += 1
    static_by_dll = {k: sorted(set(v)) for k, v in sorted(static_by_dll.items(), key=lambda kv: kv[0].lower())}

    # Optional diff against westward-2-recomp/runtime/*.c
    ww2_covered: list[str] = []
    ww2_missing: list[str] = []
    if ww2_runtime_dir and ww2_runtime_dir.is_dir():
        rt_text = "\n".join(p.read_text(errors="ignore") for p in sorted(ww2_runtime_dir.glob("*.c")))
        for dll, syms in static_by_dll.items():
            for sym in syms:
                if f'"{sym}"' in rt_text:
                    ww2_covered.append(f"{dll}!{sym}")
                else:
                    ww2_missing.append(f"{dll}!{sym}")

    static_report = {
        "total_imports": total_static,
        "dll_count": len(static_by_dll),
        "by_dll": static_by_dll,
        "ww2_runtime_covered_count": len(ww2_covered),
        "ww2_runtime_missing_count": len(ww2_missing),
        "ww2_runtime_missing": ww2_missing,
    }
    (work_dir / "static_imports.json").write_text(json.dumps(static_report, indent=2) + "\n")

    # 4. Dynamic import census (GL/AL/Win32 strings + opengl2d3d.dll exports)
    gl_al_names: set[str] = set()
    for m in re.finditer(rb"[\x20-\x7e]{4,}", raw):
        txt = m.group(0).decode("latin1")
        if API_NAME_RE.match(txt):
            gl_al_names.add(txt)

    dll_literals = sorted(set(m.group(0).decode("latin1") for m in re.finditer(rb"[A-Za-z0-9_.-]+\.dll\b", raw, re.I)))

    gl_wrapper_exports: list[str] = []
    gl_dll = retail_dir / "opengl2d3d.dll"
    if gl_dll.is_file():
        gpe = pefile.PE(str(gl_dll))
        for e in gpe.DIRECTORY_ENTRY_EXPORT.symbols:
            if e.name:
                gl_wrapper_exports.append(e.name.decode("latin1"))

    # Find slgwcsvs / COM / EShopOnline strings in unpacked image
    com_strings = sorted(
        set(
            m.group(0).decode("latin1")
            for m in re.finditer(rb"[\x20-\x7e]{4,}", rdata_bytes)
            if any(k in m.group(0).lower() for k in (b"slgwcsvs", b"eshop", b"slshop", b"clsid", b"sandlot", b"download"))
        )
    )

    dynamic_report = {
        "gl_al_api_strings_count": len(gl_al_names),
        "gl_al_api_strings": sorted(gl_al_names),
        "dll_literals": dll_literals,
        "opengl2d3d_exports_count": len(gl_wrapper_exports),
        "com_and_shop_strings": com_strings[:120],
    }
    (work_dir / "dynamic_imports.json").write_text(json.dumps(dynamic_report, indent=2) + "\n")

    report = {
        "unpacked_file": str(unpacked_path),
        "unpacked_size": len(raw),
        "unpacked_sha256": sha256_bytes(raw),
        "image_base": f"0x{base:08x}",
        "size_of_image": f"0x{pe.OPTIONAL_HEADER.SizeOfImage:08x}",
        "real_oep": f"0x{oep_va:08x}",
        "oep_disasm": oep_insns,
        "sections": sec_info,
        "static_imports_total": total_static,
        "static_dlls": len(static_by_dll),
        "ww2_runtime_missing_static": len(ww2_missing),
        "gl_al_dynamic_strings": len(gl_al_names),
        "gate0_passed": True,
    }
    (work_dir / "unpack_report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("packed_exe", type=Path, help="Path to retail packed 'Westward_III .exe'")
    ap.add_argument("-o", "--out", type=Path, default=Path("work/Westward_III_unpacked.exe"))
    ap.add_argument("--work-dir", type=Path, default=None, help="Directory for JSON reports (default: parent of -o)")
    ap.add_argument("--ww2-runtime", type=Path, default=None, help="Optional westward-2-recomp/runtime dir for import diff")
    ap.add_argument("--allow-other-input", action="store_true")
    args = ap.parse_args()

    got_sha = sha256_file(args.packed_exe)
    if got_sha != EXPECTED_PACKED_SHA256 and not args.allow_other_input:
        print(f"[unpack_pec2] packed sha256 mismatch: {got_sha} != {EXPECTED_PACKED_SHA256}", file=sys.stderr)
        return 2

    raw_bytes = args.packed_exe.read_bytes()
    pe = pefile.PE(data=raw_bytes)

    print(f"[unpack_pec2] Emulating PECompact2 stub for {args.packed_exe.name} (packed OEP={pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint:#010x})...", flush=True)
    unpacker = Pec2Unpacker(pe, raw_bytes)
    real_oep, unpacked_mem = unpacker.run()
    print(
        f"[unpack_pec2] Reached REAL OEP={real_oep:#010x} "
        f"(SEH={unpacker.seh_count}, VirtualAlloc={unpacker.valloc_count}, VirtualFree={unpacker.vfree_count}, "
        f"DLLs={len(unpacker.dll_to_hmod)}, resolved_syms={len(unpacker.thunk_to_sym)})",
        flush=True,
    )

    iat_groups = find_iat_groups(unpacked_mem, pe.OPTIONAL_HEADER.ImageBase, unpacker.thunk_to_sym)
    print(
        f"[unpack_pec2] Recovered {len(iat_groups)} IAT DLL groups "
        f"({sum(len(g[2]) for g in iat_groups)} slots, first IAT RVA={min(g[0] for g in iat_groups):#x})",
        flush=True,
    )

    rebuilt_bytes, sec_info = rebuild_pe(pe, unpacked_mem, real_oep, iat_groups)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(rebuilt_bytes)

    work_dir = args.work_dir or args.out.parent
    work_dir.mkdir(parents=True, exist_ok=True)
    report = verify_and_census(args.out, args.packed_exe.parent, work_dir, sec_info, args.ww2_runtime)

    print(f"[unpack_pec2] GATE 0 PASSED! Wrote {args.out} ({report['unpacked_size']:,} B, sha256={report['unpacked_sha256']})")
    print("[unpack_pec2] OEP disassembly:")
    for line in report["oep_disasm"][:6]:
        print(f"    {line}")
    print("[unpack_pec2] Sections:")
    for s in report["sections"]:
        print(f"    {s['name']:8s} VA={s['va']} VSz={s['virtual_size']:#x} Raw={s['raw_size']:#x} Char={s['characteristics']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
