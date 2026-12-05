#!/usr/bin/env python3
"""Generate the TM32F01765P6 flash-algorithm blob (ARMv6-M / Thumb-1).

Register map = classic STM32F1 flash controller at 0x4001D000, confirmed
empirically with `swdpoke flashtest` (program via CR bit0 stuck a word and set
EOP bit5; failure states bit2/bit4 match PGERR/WRPRTERR; LOCK bit7; unlock via
KEYR +0x04):

    KEYR    0x4001D004  unlock keys 0x45670123 / 0xCDEF89AB
    OPTKEYR 0x4001D008  option unlock (also written, harmless)
    SR      0x4001D00C  bit0 BSY, bit2 PGERR, bit4 WRPRTERR, bit5 EOP (w1c)
    CR      0x4001D010  bit0 PG, bit1 PER, bit4 OPTPG, bit5 OPTER, bit6 STRT, bit7 LOCK
    AR      0x4001D014  address for page erase

Entry points (Thumb addresses) are printed at the end and must be copied into
targets/TM32F01765P6_VENDOR.yaml together with the base64 blob.
"""

import base64
import struct

KEYR = 0x4001D004
OPTKEYR = 0x4001D008
SR = 0x4001D00C
CR = 0x4001D010
AR = 0x4001D014
IWDG_KR = 0x40003000
IWDG_PR = 0x40003004
IWDG_RLR = 0x40003008

COND = {"eq": 0, "ne": 1, "cs": 2, "hs": 2}


class Asm:
    """Tiny two-pass Thumb-1 assembler; one literal pool at the end."""

    def __init__(self):
        self.out = bytearray()
        self.labels = {}
        self.fixups = []      # (halfword_index, kind, target_label)
        self.lits = []        # literal word values (deduped)
        self.lit_index = {}
        self.ldr_sites = []   # (byte_offset, rd, value)

    # -- structure -------------------------------------------------------
    def label(self, name):
        assert name not in self.labels, name
        self.labels[name] = len(self.out)

    def align4(self):
        while len(self.out) % 4:
            self.emit16(0xBF00)  # nop

    # -- instructions ----------------------------------------------------
    def emit16(self, hw):
        self.out += struct.pack("<H", hw)

    def push(self, regs):
        mask = 0
        for r in regs:
            mask |= 1 << (8 if r in ("lr", "pc") else int(r.lstrip("r")))
        self.emit16((0xB400 if "pc" not in regs else 0xBC00) | mask)

    pop = push  # same encoding, pc handled via the reg name

    def movs_i(self, rd, imm):
        assert 0 <= imm <= 255
        self.emit16(0x2000 | (rd << 8) | imm)

    def movs_r(self, rd, rm):
        self.emit16((0 << 6) | (rm << 3) | rd)  # lsls rd, rm, #0

    def lsls_i(self, rd, rm, imm5):
        self.emit16((imm5 << 6) | (rm << 3) | rd)

    def ldr_lit(self, rd, value):
        idx = self.lit_index.setdefault(value, len(self.lits))
        if idx == len(self.lits):
            self.lits.append(value)
        self.ldr_sites.append((len(self.out), rd, value))
        self.emit16(0x4800 | (rd << 8))

    def ldr_off(self, rd, rn, imm5=0):
        self.emit16(0x6800 | (imm5 << 6) | (rn << 3) | rd)

    def ldr_reg(self, rd, rn, rm):
        self.emit16(0x5800 | (rm << 6) | (rn << 3) | rd)

    def str_off(self, rd, rn, imm5=0):
        self.emit16(0x6000 | (imm5 << 6) | (rn << 3) | rd)

    def adds_i3(self, rd, rn, imm3):
        self.emit16(0x1C00 | (imm3 << 6) | (rn << 3) | rd)

    def adds_i8(self, rd, imm8):
        self.emit16(0x3000 | (rd << 8) | imm8)

    def adds_reg(self, rd, rn, rm):
        self.emit16(0x1800 | (rm << 6) | (rn << 3) | rd)

    def subs_reg(self, rd, rn, rm):
        self.emit16(0x1A00 | (rm << 6) | (rn << 3) | rd)

    def subs_i8(self, rd, imm8):
        self.emit16(0x3800 | (rd << 8) | imm8)

    def _dp(self, opcode, rd, rm):
        self.emit16(0x4000 | (opcode << 6) | (rm << 3) | rd)

    def orrs(self, rd, rm):
        self._dp(0xC, rd, rm)

    def bics(self, rd, rm):
        self._dp(0xE, rd, rm)

    def ands(self, rd, rm):
        self._dp(0x0, rd, rm)

    def tst(self, rn, rm):
        self.emit16(0x4200 | (rm << 3) | rn)

    def cmp_i(self, rn, imm8):
        self.emit16(0x2800 | (rn << 8) | imm8)

    def cmp_r(self, rn, rm):
        self.emit16(0x4280 | (rm << 3) | rn)

    def b(self, cond, target):
        self.fixups.append((len(self.out), cond, target))
        self.emit16(0xD000 | (COND[cond] << 8))

    def b_un(self, target):
        self.fixups.append((len(self.out), None, target))
        self.emit16(0xE000)

    def bl(self, target):
        self.fixups.append((len(self.out), "bl", target))
        self.emit16(0xF000)
        self.emit16(0xF800)

    def bx_lr(self):
        self.emit16(0x4770)

    def dsb(self):
        self.emit16(0xF3BF)
        self.emit16(0x8F4F)

    def cpsid_i(self):
        self.emit16(0xB672)

    # -- final layout ------------------------------------------------------
    def finish(self):
        self.align4()
        pool_addr = len(self.out)
        for w in self.lits:
            self.out += struct.pack("<I", w)
        for byte_off, rd, value in self.ldr_sites:
            pc = (byte_off + 4) & ~3
            imm = (pool_addr + 4 * self.lit_index[value] - pc) // 4
            assert 0 <= imm <= 255, f"literal too far at {byte_off:#x}: {imm}"
            self.out[byte_off:byte_off + 2] = struct.pack("<H", 0x4800 | (rd << 8) | imm)
        for byte_off, kind, target in self.fixups:
            if kind == "bl":
                diff = self.labels[target] - (byte_off + 4)
                assert diff % 2 == 0 and -(1 << 22) < diff < (1 << 22), "bl range"
                off = (diff >> 1) & 0x3FFFFF
                self.out[byte_off:byte_off + 4] = struct.pack(
                    "<HH", 0xF000 | ((off >> 11) & 0x7FF), 0xF800 | (off & 0x7FF))
            else:
                diff = self.labels[target] - (byte_off + 4)
                if kind is None:
                    assert -2048 <= diff <= 2046, f"branch range at {byte_off:#x}"
                    off = (diff >> 1) & 0x7FF
                    hw = 0xE000 | off
                else:
                    # conditional branches take an 8-bit offset (range +-256)
                    assert -256 <= diff <= 254, f"cond branch range at {byte_off:#x}"
                    off = (diff >> 1) & 0xFF
                    hw = 0xD000 | (COND[kind] << 8) | off
                self.out[byte_off:byte_off + 2] = struct.pack("<H", hw)
        return bytes(self.out)


def wait_helper(a, suffix):
    """wait_busy: r0 = SR & 0x15 (0 = clean), 1 on timeout."""
    a.movs_i(3, 0xB0)
    a.movs_i(2, 0x15)
    a.push(["r4", "lr"])
    a.ldr_lit(4, SR)
    a.lsls_i(3, 3, 12)                 # timeout = 0xB00000 iterations
    a.label(f"wloop{suffix}")
    a.ldr_off(1, 4, 0)
    a.movs_r(0, 1)
    a.movs_r(3, 3)                     # alignment no-op with real encoding
    a.ands(0, 2)
    a.tst(1, 2)
    a.b("eq", f"wdone{suffix}")
    a.subs_i8(3, 1)
    a.cmp_i(3, 0)
    a.b("ne", f"wloop{suffix}")
    a.movs_i(0, 1)
    a.label(f"wdone{suffix}")
    a.pop(["r4", "pc"])


def build():
    entries = {}
    a = Asm()

    # ---------------- Init --------------------------------------------
    entries["Init"] = 0
    a.push(["r4", "lr"])
    a.cpsid_i()
    # extend/defuse the independent watchdog like the vendor driver does:
    # refresh, open the PR/RLR write window, then prescaler 256 + RLR 4095
    # (~33 s at LSI/4). Harmless when the IWDG is not running.
    a.ldr_lit(3, IWDG_KR)
    a.ldr_lit(2, 0x0000AAAA)
    a.str_off(2, 3)
    a.ldr_lit(2, 0x00005555)
    a.str_off(2, 3)
    a.ldr_lit(3, IWDG_PR)
    a.movs_i(2, 6)
    a.str_off(2, 3)
    a.ldr_lit(3, IWDG_RLR)
    a.ldr_lit(2, 0x00000FFF)
    a.str_off(2, 3)
    # unlock flash: both key registers
    a.ldr_lit(3, KEYR)
    a.ldr_lit(2, 0x45670123)
    a.str_off(2, 3)
    a.ldr_lit(2, 0xCDEF89AB)
    a.str_off(2, 3)
    a.ldr_lit(3, OPTKEYR)
    a.ldr_lit(2, 0x45670123)
    a.str_off(2, 3)
    a.ldr_lit(2, 0xCDEF89AB)
    a.str_off(2, 3)
    a.dsb()
    a.bl("wait_init")
    a.pop(["r4", "pc"])
    a.label("wait_init")
    wait_helper(a, "_i")

    # ---------------- UnInit (lock) ------------------------------------
    entries["UnInit"] = len(a.out)
    a.ldr_lit(3, CR)
    a.ldr_off(2, 3)
    a.movs_i(1, 0x80)
    a.orrs(2, 1)
    a.str_off(2, 3)
    a.movs_i(0, 0)
    a.bx_lr()

    # ---------------- erase_sector(adr r0) -----------------------------
    entries["erase_sector"] = len(a.out)
    a.label("erase_sector_fn")
    a.push(["r4", "r5", "r6", "lr"])
    a.movs_r(6, 0)
    a.bl("wait_e")
    a.cmp_i(0, 0)
    a.b("ne", "efail")
    a.movs_i(5, 0x02)                  # PER (F1 bit1)
    a.ldr_lit(4, CR)
    a.ldr_off(3, 4)
    a.orrs(3, 5)
    a.str_off(3, 4)                    # CR |= PER
    a.ldr_lit(3, AR)
    a.str_off(6, 3)                    # AR = adr
    a.movs_i(3, 0x40)                  # STRT
    a.ldr_off(2, 4)
    a.orrs(3, 2)
    a.str_off(3, 4)                    # CR |= STRT
    a.dsb()
    a.bl("wait_e")
    a.cmp_i(0, 0)
    a.b("ne", "efail")
    a.ldr_lit(3, SR)
    a.movs_i(1, 0x20)
    a.ldr_off(2, 3)
    a.orrs(2, 1)
    a.str_off(2, 3)                    # SR |= EOP (ack, w1c)
    a.movs_i(1, 0x02)
    a.ldr_off(3, 4)
    a.bics(3, 1)
    a.str_off(3, 4)                    # CR &= ~PER
    a.dsb()
    a.movs_i(0, 0)
    a.b_un("edone")
    a.label("efail")
    a.movs_i(0, 1)
    a.label("edone")
    a.pop(["r4", "r5", "r6", "pc"])
    a.label("wait_e")
    wait_helper(a, "_e")

    # ---------------- program_page(adr r0, sz r1, buf r2) ---------------
    entries["program_page"] = len(a.out)
    a.push(["r4", "r5", "r6", "r7", "lr"])
    a.movs_r(3, 2)                     # r3 = buf
    a.movs_r(4, 0)                     # r4 = cursor = adr
    a.adds_i8(1, 3)                    # sz += 3
    a.movs_i(5, 3)
    a.bics(1, 5)                       # sz &= ~3
    a.adds_reg(5, 1, 0)                # r5 = end = adr + sz
    a.subs_reg(3, 3, 0)                # r3 = buf - adr
    a.ldr_lit(6, CR)
    a.ldr_lit(7, SR)
    a.label("ploop")
    a.cmp_r(4, 5)
    a.b("cs", "pdone")                 # cursor >= end
    a.bl("wait_p")
    a.cmp_i(0, 0)
    a.b("ne", "pfail")
    a.movs_i(1, 0x01)                  # PG (F1 bit0, confirmed by flashtest)
    a.ldr_off(2, 6)
    a.orrs(2, 1)
    a.str_off(2, 6)                    # CR |= PG
    a.ldr_reg(1, 3, 4)                 # word = (buf - adr)[cursor]
    a.str_off(1, 4)                    # *cursor = word
    a.dsb()
    a.bl("wait_p")
    a.cmp_i(0, 0)
    a.b("ne", "pfail")
    a.movs_i(1, 0x20)
    a.ldr_off(2, 7)
    a.orrs(2, 1)
    a.str_off(2, 7)                    # SR |= EOP (ack)
    a.movs_i(1, 0x01)
    a.ldr_off(2, 6)
    a.bics(2, 1)
    a.str_off(2, 6)                    # CR &= ~PG
    a.dsb()
    a.adds_i8(4, 4)                    # cursor += 4
    a.b_un("ploop")
    a.label("pdone")
    a.movs_i(0, 0)
    a.b_un("pout")
    a.label("pfail")
    a.movs_i(0, 1)
    a.label("pout")
    a.pop(["r4", "r5", "r6", "r7", "pc"])
    a.label("wait_p")
    wait_helper(a, "_p")

    # ---------------- erase_all ----------------------------------------
    entries["erase_all"] = len(a.out)
    a.push(["r4", "lr"])
    a.movs_i(4, 0x80)
    a.lsls_i(4, 4, 20)                 # r4 = 0x08000000
    a.label("aloop")
    a.movs_r(0, 4)
    a.bl("erase_sector_fn")
    a.cmp_i(0, 0)
    a.b("ne", "afail")
    a.movs_i(3, 0x80)
    a.lsls_i(3, 3, 3)                  # r3 = 0x400
    a.adds_reg(4, 4, 3)                # r4 += 0x400
    a.ldr_lit(3, 0x08010000)
    a.cmp_r(4, 3)
    a.b("ne", "aloop")
    a.movs_i(0, 0)
    a.b_un("adone")
    a.label("afail")
    a.movs_i(0, 1)
    a.label("adone")
    a.pop(["r4", "pc"])

    blob = a.finish()
    for k, v in entries.items():
        entries[k] = v  # byte offsets; YAML wants +1 (Thumb)
    return blob, entries


if __name__ == "__main__":
    blob, entries = build()
    with open("f017_f1.bin", "wb") as f:
        f.write(blob)
    print(f"blob: {len(blob)} bytes -> f017_f1.bin")
    names = {"Init": "pc_init", "UnInit": "pc_uninit", "erase_sector": "pc_erase_sector",
             "program_page": "pc_program_page", "erase_all": "pc_erase_all"}
    for k, yaml_name in names.items():
        print(f"  {yaml_name}: {entries[k] + 1:#x}   (code at {entries[k]:#x})")
    print(f"  data_section_offset: {len(blob):#x}")
    print("instructions (base64):")
    print(base64.b64encode(blob).decode())
