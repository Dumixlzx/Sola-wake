#!/usr/bin/env python3
"""
Generate microSD binary CJK font (CJK16.BIN) and optional tiny Flash UI fallback
header (muse_font_cjk_ui_16.h) directly from upstream muse-gadget-sdk's
esp32/components/muse/fonts/muse_font_cjk_16.c.

Example:
    python3 tools/gen_cjk_sd_font.py --sdk ./sdk --out ./CJK16.BIN
"""
import argparse
import os
import re
import struct
import zlib


def main():
    ap = argparse.ArgumentParser(description="Build CJK16.BIN for /sola_sd/FONTS/CJK16.BIN")
    ap.add_argument("--sdk", default="sdk", help="Path to patched muse-gadget-sdk checkout")
    ap.add_argument("--out", default="CJK16.BIN", help="Output path for CJK16.BIN")
    ap.add_argument("--ui-header", default=None, help="Optional output path to regenerate muse_font_cjk_ui_16.h")
    args = ap.parse_args()

    src_font = os.path.join(args.sdk, "esp32", "components", "muse", "fonts", "muse_font_cjk_16.c")
    src_lang = os.path.join(args.sdk, "esp32", "components", "muse", "muse_lang.c")

    with open(src_font, "r", encoding="utf-8") as f:
        text = f.read()

    m_bmp_start = text.index("glyph_bitmap[] = {")
    m_bmp_end = text.index("};", m_bmp_start)
    bmp_section = re.sub(r"/\*.*?\*/", "", text[m_bmp_start:m_bmp_end], flags=re.S)
    bitmap_bytes = bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{1,2})", bmp_section))

    m_dsc_start = text.index("glyph_dsc[] = {")
    m_dsc_end = text.index("};", m_dsc_start)
    dsc_re = re.compile(
        r"\{\s*\.bitmap_index\s*=\s*(\d+),\s*\.adv_w\s*=\s*(\d+),\s*\.box_w\s*=\s*(\d+),"
        r"\s*\.box_h\s*=\s*(\d+),\s*\.ofs_x\s*=\s*(-?\d+),\s*\.ofs_y\s*=\s*(-?\d+)\s*\}"
    )
    glyphs = [tuple(int(m.group(i)) for i in range(1, 7)) for m in dsc_re.finditer(text[m_dsc_start:m_dsc_end])]

    m_cm_start = text.index("cmaps[] =")
    m_cm_end = text.index("};", m_cm_start)
    cm_re = re.compile(
        r"\.range_start\s*=\s*(\d+),\s*\.range_length\s*=\s*(\d+),\s*\.glyph_id_start\s*=\s*(\d+)"
    )
    cmaps = sorted(
        [(int(m.group(1)), int(m.group(2)), int(m.group(3))) for m in cm_re.finditer(text[m_cm_start:m_cm_end])],
        key=lambda x: x[0],
    )

    for bidx, _, bw, bh, _, _ in glyphs:
        blen = (bw * bh + 7) // 8
        assert blen <= 48 and bidx + blen <= len(bitmap_bytes)

    header_size = 40
    cmap_offset = header_size
    cmap_blob = b"".join(struct.pack("<IHHI", rs, rl, 0, gs) for rs, rl, gs in cmaps)
    dsc_offset = cmap_offset + len(cmap_blob)
    dsc_blob = b"".join(
        struct.pack("<IHBBbbH", bidx, adv_w, bw, bh, ox, oy, (bw * bh + 7) // 8)
        for bidx, adv_w, bw, bh, ox, oy in glyphs
    )
    bitmap_offset = dsc_offset + len(dsc_blob)
    body = cmap_blob + dsc_blob + bitmap_bytes
    body_crc = zlib.crc32(body) & 0xFFFFFFFF

    header = struct.pack(
        "<4sHHHHIIIIIII",
        b"SLF1", 1, 17, 2, 1,
        len(cmaps), len(glyphs),
        cmap_offset, dsc_offset, bitmap_offset, len(bitmap_bytes), body_crc,
    )
    full_bin = header + body
    file_crc = zlib.crc32(full_bin) & 0xFFFFFFFF
    with open(args.out, "wb") as f:
        f.write(full_bin)
    print(f"Wrote {args.out}: {len(full_bin)} bytes, glyphs={len(glyphs)}, crc32=0x{file_crc:08x}")

    if args.ui_header:
        def lookup_gid(cp):
            for rs, rl, gs in cmaps:
                if rs <= cp < rs + rl:
                    return gs + (cp - rs)
            return 0

        with open(src_lang, "r", encoding="utf-8") as f:
            lang_text = f.read()
        extra = "，。、？！：；（）【】「」《》“”‘’…—·　℃％＋－＝／０１２３４５６７８９"
        ui_chars = sorted({ord(ch) for ch in (lang_text + extra) if ord(ch) >= 0x80 and lookup_gid(ord(ch)) != 0})
        ui_bmp = bytearray()
        ui_entries = []
        for cp in ui_chars:
            bidx, adv_w, bw, bh, ox, oy = glyphs[lookup_gid(cp)]
            blen = (bw * bh + 7) // 8
            off = len(ui_bmp)
            ui_bmp += bitmap_bytes[bidx:bidx + blen]
            ui_entries.append((cp, off, adv_w, bw, bh, ox, oy))
        with open(args.ui_header, "w", encoding="utf-8", newline="\n") as f:
            f.write("/* Auto-generated tiny UI CJK fallback table (16px 1bpp from muse_font_cjk_16.c). */\n\n")
            f.write("#pragma once\n\n#include <stdint.h>\n\n")
            f.write("typedef struct {\n    uint32_t cp;\n    uint16_t bmp_ofs;\n    uint16_t adv_w;\n"
                    "    uint8_t  box_w;\n    uint8_t  box_h;\n    int8_t   ofs_x;\n    int8_t   ofs_y;\n"
                    "} muse_cjk_ui_glyph_t;\n\n")
            f.write(f"static const uint8_t s_cjk_ui_bmp[{len(ui_bmp)}] = {{\n")
            for i in range(0, len(ui_bmp), 16):
                f.write("    " + ", ".join(f"0x{b:02x}" for b in ui_bmp[i:i + 16]) + ",\n")
            f.write("};\n\n")
            f.write(f"static const muse_cjk_ui_glyph_t s_cjk_ui_glyphs[{len(ui_entries)}] = {{\n")
            for cp, off, adv_w, bw, bh, ox, oy in ui_entries:
                f.write(f"    {{ 0x{cp:04X}u, {off}u, {adv_w}u, {bw}u, {bh}u, {ox}, {oy} }},\n")
            f.write("};\n")
        print(f"Wrote {args.ui_header}: {len(ui_entries)} glyphs, {len(ui_bmp) + len(ui_entries) * 12} bytes")


if __name__ == "__main__":
    main()
