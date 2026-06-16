#!/usr/bin/env python3
"""
imgforensics.py — Digital Image Forensics Toolkit
Combines: exiftool, binwalk, steghide, stegseek, zsteg, zbarimg, strings,
          xxd, foremost, scalpel, outguess, stegsnow, pngcheck, ffmpeg,
          ImageMagick (identify/convert), file, and Python-based analysis.

Usage:
  python imgforensics.py <image> [options]
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import json
import hashlib
import struct
import textwrap
from datetime import datetime
from pathlib import Path

# ── third-party (venv) ────────────────────────────────────────────────────────
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent / ".env")
except ImportError:
    pass  # dotenv optional

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich import box
    RICH = True
except ImportError:
    RICH = False

try:
    from PIL import Image, ImageOps, ImageFilter
    PIL_OK = True
except ImportError:
    PIL_OK = False

try:
    import numpy as np
    NP_OK = True
except ImportError:
    NP_OK = False

# ── configuration from .env ───────────────────────────────────────────────────
OUTPUT_DIR     = os.getenv("OUTPUT_DIR",       "./forensics_output")
WORDLIST_PATHS = os.getenv("WORDLIST_PATHS",   "/usr/share/wordlists/rockyou.txt")
STEGHIDE_PASS  = os.getenv("STEGHIDE_PASSPHRASE", "")
BINWALK_DEPTH  = int(os.getenv("BINWALK_DEPTH",   "8"))
MAX_FILE_SIZE  = int(os.getenv("MAX_FILE_SIZE",   "0"))
TOOL_TIMEOUT   = int(os.getenv("TOOL_TIMEOUT",    "60"))
ZSTEG_BITS     = os.getenv("ZSTEG_BITS",          "1,2,3,4")
VERBOSE        = os.getenv("VERBOSE", "false").lower() == "true"

# ── console helper ────────────────────────────────────────────────────────────
if RICH:
    _con = Console()
    def info(msg):  _con.print(f"[cyan][*][/cyan] {msg}")
    def ok(msg):    _con.print(f"[green][+][/green] {msg}")
    def warn(msg):  _con.print(f"[yellow][!][/yellow] {msg}")
    def err(msg):   _con.print(f"[red][✗][/red] {msg}")
    def head(msg):  _con.print(Panel(msg, style="bold magenta"))
    def section(t): _con.rule(f"[bold white]{t}[/bold white]")
else:
    def info(msg):  print(f"[*] {msg}")
    def ok(msg):    print(f"[+] {msg}")
    def warn(msg):  print(f"[!] {msg}")
    def err(msg):   print(f"[✗] {msg}")
    def head(msg):  print(f"\n{'='*60}\n  {msg}\n{'='*60}")
    def section(t): print(f"\n── {t} " + "─"*max(0, 55-len(t)))

# ── tool availability cache ───────────────────────────────────────────────────
_tool_cache: dict[str, str | None] = {}

def tool_path(name: str) -> str | None:
    if name not in _tool_cache:
        _tool_cache[name] = shutil.which(name)
    return _tool_cache[name]

def has(name: str) -> bool:
    return tool_path(name) is not None

# ── subprocess helpers ────────────────────────────────────────────────────────
def run(cmd: list[str], timeout: int = TOOL_TIMEOUT,
        capture: bool = True, cwd: str | None = None) -> tuple[int, str, str]:
    """Run a command; return (returncode, stdout, stderr)."""
    try:
        r = subprocess.run(
            cmd, capture_output=capture, text=True,
            timeout=timeout, cwd=cwd
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return -1, "", f"timeout after {timeout}s"
    except Exception as exc:
        return -2, "", str(exc)

def run_write(cmd: list[str], out_file: str, timeout: int = TOOL_TIMEOUT,
              cwd: str | None = None) -> tuple[int, str]:
    """Run a command, write stdout to out_file; return (rc, stderr)."""
    try:
        with open(out_file, "w") as fh:
            r = subprocess.run(
                cmd, stdout=fh, stderr=subprocess.PIPE,
                text=True, timeout=timeout, cwd=cwd
            )
        return r.returncode, r.stderr or ""
    except Exception as exc:
        return -2, str(exc)

# ── image type detection ──────────────────────────────────────────────────────
MAGIC_BYTES: list[tuple[bytes, str, str]] = [
    (b"\x89PNG\r\n\x1a\n",       "PNG",  "image/png"),
    (b"\xff\xd8\xff",            "JPEG", "image/jpeg"),
    (b"GIF87a",                   "GIF",  "image/gif"),
    (b"GIF89a",                   "GIF",  "image/gif"),
    (b"BM",                       "BMP",  "image/bmp"),
    (b"II\x2a\x00",              "TIFF", "image/tiff"),
    (b"MM\x00\x2a",              "TIFF", "image/tiff"),
    (b"RIFF",                     "WEBP", "image/webp"),   # needs extra check
    (b"\x00\x00\x01\x00",        "ICO",  "image/x-icon"),
    (b"PK\x03\x04",              "ZIP",  "application/zip"),
    (b"\x1f\x8b",                "GZIP", "application/gzip"),
    (b"%PDF",                    "PDF",  "application/pdf"),
]

def detect_type(path: str) -> tuple[str, str]:
    """Return (TYPE, mime) by reading magic bytes + `file` fallback."""
    try:
        with open(path, "rb") as fh:
            header = fh.read(16)
        for magic, fmt, mime in MAGIC_BYTES:
            if header[:len(magic)] == magic:
                if fmt == "WEBP":
                    if header[8:12] == b"WEBP":
                        return fmt, mime
                    continue
                return fmt, mime
    except OSError:
        pass

    # fallback: `file` command
    rc, out, _ = run(["file", "--brief", "--mime-type", path], timeout=5)
    if rc == 0 and out.strip():
        mime = out.strip()
        fmt = mime.split("/")[-1].upper().replace("X-", "").replace("JPEG", "JPEG")
        return fmt, mime
    return "UNKNOWN", "application/octet-stream"

# ── hash helpers ─────────────────────────────────────────────────────────────
def file_hashes(path: str) -> dict[str, str]:
    h = {a: hashlib.new(a) for a in ("md5", "sha1", "sha256")}
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            for hh in h.values():
                hh.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}

# ── output directory setup ────────────────────────────────────────────────────
def make_output_dir(image_path: str) -> str:
    stem = Path(image_path).stem
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    out  = Path(OUTPUT_DIR) / f"{stem}_{ts}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "extracted").mkdir(exist_ok=True)
    return str(out)

# ═════════════════════════════════════════════════════════════════════════════
#  TOOL MODULES
# ═════════════════════════════════════════════════════════════════════════════

def run_file(image: str, out_dir: str) -> dict:
    section("file — magic bytes / type identification")
    if not has("file"):
        warn("file not found"); return {}
    rc, out, _ = run(["file", image])
    if rc == 0:
        ok(out.strip())
        _save(out_dir, "file.txt", out)
    return {"file": out.strip()}


def run_identify(image: str, out_dir: str) -> dict:
    section("identify — ImageMagick detailed image info")
    if not has("identify"):
        warn("identify not found"); return {}
    rc, out, _ = run(["identify", "-verbose", image])
    if rc == 0:
        _save(out_dir, "identify.txt", out)
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        for l in lines[:30]:
            info(l)
        if len(lines) > 30:
            info(f"  … ({len(lines)-30} more lines saved to identify.txt)")
    return {"identify": out}


def run_exiftool(image: str, out_dir: str) -> dict:
    section("exiftool — EXIF / metadata extraction")
    if not has("exiftool"):
        warn("exiftool not found"); return {}
    rc, out, _ = run(["exiftool", "-a", "-u", "-g1", image])
    if rc == 0:
        _save(out_dir, "exiftool.txt", out)
        # highlight interesting tags
        highlights = ("GPS", "Comment", "Author", "Creator", "Software",
                      "Warning", "Thumbnail", "Preview", "Maker")
        for line in out.splitlines():
            if any(h.lower() in line.lower() for h in highlights):
                ok(f"  {line.strip()}")
            elif VERBOSE:
                info(f"  {line.strip()}")
        ok("Full metadata → exiftool.txt")
    return {"exiftool": out}


def run_strings(image: str, out_dir: str, min_len: int = 6) -> dict:
    section(f"strings — printable strings (min {min_len} chars)")
    if not has("strings"):
        warn("strings not found"); return {}
    rc, out, _ = run(["strings", f"-n{min_len}", image])
    if rc == 0:
        _save(out_dir, "strings.txt", out)
        count = len(out.splitlines())
        ok(f"  {count} strings extracted → strings.txt")
        # show anything that looks interesting
        for line in out.splitlines():
            if re.search(r"(flag|ctf|pass|secret|key|http|ssh|BEGIN\s+\w+\s+KEY)", line, re.I):
                ok(f"  [INTERESTING] {line.strip()}")
    return {"strings_count": len(out.splitlines())}


def run_xxd(image: str, out_dir: str) -> dict:
    section("xxd — hex dump (first 512 bytes)")
    if not has("xxd"):
        warn("xxd not found"); return {}
    rc, out, _ = run(["xxd", "-l", "512", image])
    if rc == 0:
        _save(out_dir, "hexdump.txt", out)
        if VERBOSE:
            for l in out.splitlines():
                info(f"  {l}")
        ok("Hex dump → hexdump.txt")
    return {}


def run_zbarimg(image: str, out_dir: str) -> dict:
    section("zbarimg — QR / barcode detection")
    if not has("zbarimg"):
        warn("zbarimg not found"); return {}
    rc, out, _ = run(["zbarimg", "--quiet", image])
    if rc == 0 and out.strip():
        ok(f"  Barcode found: {out.strip()}")
        _save(out_dir, "zbarimg.txt", out)
        return {"barcodes": out.strip()}
    else:
        info("  No barcodes / QR codes found")
    return {}


def run_pngcheck(image: str, out_dir: str) -> dict:
    section("pngcheck — PNG chunk / integrity analysis")
    if not has("pngcheck"):
        warn("pngcheck not found"); return {}
    rc, out, _ = run(["pngcheck", "-v", "-t", "-7", image])
    _save(out_dir, "pngcheck.txt", out)
    for line in out.splitlines():
        if re.search(r"(error|warning|invalid|corrupt)", line, re.I):
            warn(f"  {line.strip()}")
        elif VERBOSE:
            info(f"  {line.strip()}")
    ok("PNG chunk analysis → pngcheck.txt")
    return {"pngcheck_rc": rc}


def run_binwalk(image: str, out_dir: str) -> dict:
    section("binwalk — embedded file / signature scan + extract")
    if not has("binwalk"):
        warn("binwalk not found"); return {}
    extract_dir = os.path.join(out_dir, "extracted", "binwalk")
    os.makedirs(extract_dir, exist_ok=True)
    # signature scan
    rc, out, _ = run(["binwalk", image])
    _save(out_dir, "binwalk_scan.txt", out)
    hits = [l for l in out.splitlines() if re.match(r"^\d+", l.strip())]
    if hits:
        ok(f"  {len(hits)} signature(s) found:")
        for h in hits:
            ok(f"    {h.strip()}")
        # extract
        info("  Extracting embedded files ...")
        rc2, out2, err2 = run(
            ["binwalk", f"--depth={BINWALK_DEPTH}", "-e", "-C", extract_dir, image],
            timeout=TOOL_TIMEOUT * 2
        )
        _save(out_dir, "binwalk_extract.txt", out2 + "\n" + err2)
        ok(f"  Extracted → {extract_dir}")
    else:
        info("  No embedded signatures detected")
    return {"binwalk_hits": len(hits), "binwalk_extract_dir": extract_dir}


def run_foremost(image: str, out_dir: str) -> dict:
    section("foremost — file carving")
    if not has("foremost"):
        warn("foremost not found (apt install foremost)"); return {}
    carved_dir = os.path.join(out_dir, "extracted", "foremost")
    os.makedirs(carved_dir, exist_ok=True)
    rc, out, err = run(["foremost", "-i", image, "-o", carved_dir, "-T"],
                       timeout=TOOL_TIMEOUT * 2)
    _save(out_dir, "foremost.txt", out + "\n" + err)
    audit = os.path.join(carved_dir, "audit.txt")
    if os.path.exists(audit):
        with open(audit) as fh:
            summary = fh.read()
        ok(f"  Foremost carved → {carved_dir}")
        for line in summary.splitlines()[-15:]:
            info(f"  {line}")
    else:
        info("  No files carved by foremost")
    return {"foremost_dir": carved_dir}


def run_scalpel(image: str, out_dir: str) -> dict:
    section("scalpel — file carving (alternative)")
    if not has("scalpel"):
        warn("scalpel not found (apt install scalpel)"); return {}
    carved_dir = os.path.join(out_dir, "extracted", "scalpel")
    os.makedirs(carved_dir, exist_ok=True)
    rc, out, err = run(["scalpel", "-o", carved_dir, image],
                       timeout=TOOL_TIMEOUT * 2)
    _save(out_dir, "scalpel.txt", out + "\n" + err)
    ok(f"  Scalpel output → {carved_dir}")
    return {"scalpel_dir": carved_dir}


def run_steghide(image: str, out_dir: str) -> dict:
    section("steghide — extract hidden data (JPEG / BMP)")
    if not has("steghide"):
        warn("steghide not found"); return {}
    extracted = os.path.join(out_dir, "extracted", "steghide_out.bin")
    passphrases = [STEGHIDE_PASS] if STEGHIDE_PASS else [""]
    for pw in passphrases:
        cmd = ["steghide", "extract", "-sf", image, "-p", pw, "-f", "-xf", extracted]
        rc, out, err = run(cmd)
        if rc == 0:
            ok(f"  steghide extracted (passphrase='{pw}') → {extracted}")
            _save(out_dir, "steghide.txt", out)
            return {"steghide_extracted": extracted, "steghide_pass": pw}
    info("  steghide: no data extracted with blank passphrase (try stegseek for brute-force)")
    return {}


def run_stegseek(image: str, out_dir: str) -> dict:
    section("stegseek — steghide brute-force cracker")
    if not has("stegseek"):
        warn("stegseek not found"); return {}
    wordlist = _first_wordlist()
    if not wordlist:
        warn("  No wordlist found — set WORDLIST_PATHS in .env"); return {}
    extracted = os.path.join(out_dir, "extracted", "stegseek_out.bin")
    rc, out, err = run(
        ["stegseek", "--crack", image, wordlist, extracted, "--threads", "4"],
        timeout=TOOL_TIMEOUT * 4
    )
    output = out + "\n" + err
    _save(out_dir, "stegseek.txt", output)
    if rc == 0 and os.path.exists(extracted):
        ok(f"  stegseek cracked! → {extracted}")
        pw_match = re.search(r'passphrase.*?["\'](.+?)["\']', output, re.I)
        pw = pw_match.group(1) if pw_match else "unknown"
        ok(f"  Passphrase: {pw}")
        return {"stegseek_extracted": extracted, "stegseek_pass": pw}
    else:
        info("  stegseek: no match found in wordlist")
    return {}


def run_zsteg(image: str, out_dir: str) -> dict:
    section("zsteg — PNG / BMP LSB steganography")
    if not has("zsteg"):
        warn("zsteg not found (gem install zsteg)"); return {}
    # all channels scan
    rc, out, err = run(["zsteg", "-a", image], timeout=TOOL_TIMEOUT * 2)
    _save(out_dir, "zsteg.txt", out + "\n" + err)
    hits = []
    for line in out.splitlines():
        if re.search(r"(text|file|b[1-8],|extradata)", line, re.I):
            ok(f"  {line.strip()}")
            hits.append(line.strip())
    if not hits:
        info("  zsteg: nothing interesting found")
    # extract payload for each interesting channel
    for hit in hits:
        m = re.match(r"^\s*(\S+)\s+\.\.\s+", hit)
        if m:
            channel = m.group(1)
            ext_file = os.path.join(out_dir, "extracted", f"zsteg_{channel.replace(',','_')}.bin")
            run(["zsteg", "-e", channel, "-o", ext_file, image])
    return {"zsteg_hits": hits}


def run_outguess(image: str, out_dir: str) -> dict:
    section("outguess — JPEG steganography")
    if not has("outguess"):
        warn("outguess not found (apt install outguess)"); return {}
    extracted = os.path.join(out_dir, "extracted", "outguess_out.txt")
    rc, out, err = run(["outguess", "-r", image, extracted])
    combined = out + "\n" + err
    _save(out_dir, "outguess.txt", combined)
    if rc == 0 and os.path.exists(extracted) and os.path.getsize(extracted) > 0:
        ok(f"  outguess extracted → {extracted}")
    else:
        info("  outguess: no hidden data found")
    return {}


def run_stegsnow(image: str, out_dir: str) -> dict:
    section("stegsnow — whitespace steganography (BMP/text)")
    if not has("stegsnow"):
        warn("stegsnow not found (apt install stegsnow)"); return {}
    rc, out, err = run(["stegsnow", "-C", image])
    combined = out + "\n" + err
    _save(out_dir, "stegsnow.txt", combined)
    if out.strip():
        ok(f"  stegsnow found: {out.strip()[:200]}")
    else:
        info("  stegsnow: no whitespace-encoded data found")
    return {}


def run_ffmpeg_frames(image: str, out_dir: str) -> dict:
    section("ffmpeg — extract frames (GIF / WEBP animation)")
    if not has("ffmpeg"):
        warn("ffmpeg not found"); return {}
    frames_dir = os.path.join(out_dir, "extracted", "frames")
    os.makedirs(frames_dir, exist_ok=True)
    pattern = os.path.join(frames_dir, "frame_%04d.png")
    rc, out, err = run(["ffmpeg", "-i", image, pattern, "-y"],
                       timeout=TOOL_TIMEOUT)
    count = len(list(Path(frames_dir).glob("*.png")))
    if count:
        ok(f"  {count} frames extracted → {frames_dir}")
        # run zbar on each frame
        if has("zbarimg"):
            for f in sorted(Path(frames_dir).glob("*.png"))[:20]:
                rc2, out2, _ = run(["zbarimg", "--quiet", str(f)])
                if rc2 == 0 and out2.strip():
                    ok(f"  Barcode in {f.name}: {out2.strip()}")
    else:
        info("  ffmpeg: no frames extracted")
    return {"frames": count}


def run_python_analysis(image: str, out_dir: str, img_type: str) -> dict:
    section("Python PIL / NumPy analysis")
    results = {}
    if not PIL_OK:
        warn("Pillow not installed in venv"); return {}

    try:
        img = Image.open(image)
    except Exception as exc:
        warn(f"  PIL cannot open image: {exc}"); return {}

    info(f"  Mode: {img.mode}  Size: {img.size}  Format: {img.format}")
    results["mode"] = img.mode
    results["size"] = img.size

    # ── extra hidden data after IEND (PNG) ────────────────────────────────
    if img_type == "PNG":
        _check_png_appended(image, out_dir, results)

    # ── alpha channel analysis ────────────────────────────────────────────
    if img.mode in ("RGBA", "LA"):
        _analyze_alpha(img, out_dir, results)

    # ── LSB analysis (NumPy) ──────────────────────────────────────────────
    if NP_OK and img.mode in ("RGB", "RGBA", "L"):
        _analyze_lsb(img, out_dir, results)

    # ── colour histogram anomalies ────────────────────────────────────────
    _analyze_histogram(img, out_dir, results)

    # ── ICC / embedded profile ───────────────────────────────────────────
    if hasattr(img, "info") and img.info:
        _check_embedded_profile(img, out_dir, results)

    return results


def _check_png_appended(image: str, out_dir: str, results: dict):
    with open(image, "rb") as fh:
        data = fh.read()
    iend = data.rfind(b"IEND")
    if iend == -1:
        return
    after_iend = iend + 8  # IEND chunk = 4-len + 4-type + 4-crc = skip 8 after marker
    trailer = data[after_iend:]
    if len(trailer) > 0:
        warn(f"  {len(trailer)} bytes appended AFTER IEND chunk!")
        trailer_path = os.path.join(out_dir, "extracted", "png_trailer.bin")
        with open(trailer_path, "wb") as fh:
            fh.write(trailer)
        ok(f"  Trailer saved → {trailer_path}")
        results["png_trailer"] = len(trailer)


def _analyze_alpha(img: "Image.Image", out_dir: str, results: dict):
    import numpy as np
    arr = np.array(img)
    alpha = arr[:, :, -1]
    unique_alpha = np.unique(alpha)
    if len(unique_alpha) > 2:
        info(f"  Alpha channel has {len(unique_alpha)} unique values — may hide data")
        # save alpha as greyscale PNG
        alpha_img = Image.fromarray(alpha)
        alpha_path = os.path.join(out_dir, "extracted", "alpha_channel.png")
        alpha_img.save(alpha_path)
        ok(f"  Alpha channel saved → {alpha_path}")
        results["alpha_unique_values"] = len(unique_alpha)


def _analyze_lsb(img: "Image.Image", out_dir: str, results: dict):
    import numpy as np
    arr = np.array(img.convert("RGB"))
    # extract bit-plane 0 (LSB)
    lsb = (arr & 1) * 255
    lsb_img = Image.fromarray(lsb.astype(np.uint8))
    lsb_path = os.path.join(out_dir, "extracted", "lsb_plane.png")
    lsb_img.save(lsb_path)
    ok(f"  LSB bit-plane image → {lsb_path}")
    # chi-square randomness test per channel
    for ch, name in enumerate(["R", "G", "B"]):
        flat = arr[:, :, ch].flatten()
        even = np.sum(flat % 2 == 0)
        odd  = np.sum(flat % 2 == 1)
        ratio = min(even, odd) / max(even, odd) if max(even, odd) > 0 else 0
        if ratio > 0.92:
            ok(f"  LSB {name}-channel chi² ratio={ratio:.4f} — HIGH randomness (likely steganography!)")
            results[f"lsb_{name}_suspicious"] = True
        elif VERBOSE:
            info(f"  LSB {name}-channel chi² ratio={ratio:.4f}")


def _analyze_histogram(img: "Image.Image", out_dir: str, results: dict):
    import numpy as np
    arr = np.array(img.convert("RGB"))
    report = []
    for ch, name in enumerate(["R", "G", "B"]):
        hist, _ = np.histogram(arr[:, :, ch].flatten(), bins=256, range=(0, 256))
        zeros = int(np.sum(hist == 0))
        if zeros > 64:
            report.append(f"{name}: {zeros} empty bins — palette/compression artefact")
    if report:
        warn("  Histogram anomalies: " + "; ".join(report))
        results["histogram_anomalies"] = report


def _check_embedded_profile(img: "Image.Image", out_dir: str, results: dict):
    if "icc_profile" in img.info:
        profile_data = img.info["icc_profile"]
        profile_path = os.path.join(out_dir, "extracted", "icc_profile.bin")
        with open(profile_path, "wb") as fh:
            fh.write(profile_data)
        ok(f"  ICC colour profile ({len(profile_data)}B) → {profile_path}")
        results["icc_profile_size"] = len(profile_data)
    if "exif" in img.info:
        exif_path = os.path.join(out_dir, "extracted", "embedded_exif.bin")
        with open(exif_path, "wb") as fh:
            fh.write(img.info["exif"])
        ok(f"  Embedded EXIF blob → {exif_path}")
    for key in ("comment", "Comment", "Description", "Software"):
        if key in img.info:
            ok(f"  Image comment/description: {img.info[key]}")
            results[f"image_{key}"] = str(img.info[key])


# ═════════════════════════════════════════════════════════════════════════════
#  IMAGE REVERSE / TRANSFORM
# ═════════════════════════════════════════════════════════════════════════════

def reverse_image(image: str, out_dir: str, modes: list[str]):
    section("Image Reverse / Transform operations")
    if not PIL_OK:
        warn("Pillow not available — cannot transform image"); return

    try:
        img = Image.open(image)
    except Exception as exc:
        err(f"Cannot open image: {exc}"); return

    transforms = {
        "flip_h":     ("Flipped horizontally",   lambda i: ImageOps.mirror(i)),
        "flip_v":     ("Flipped vertically",      lambda i: ImageOps.flip(i)),
        "rotate_90":  ("Rotated 90°",             lambda i: i.rotate(90,  expand=True)),
        "rotate_180": ("Rotated 180°",            lambda i: i.rotate(180, expand=True)),
        "rotate_270": ("Rotated 270°",            lambda i: i.rotate(270, expand=True)),
        "invert":     ("Colours inverted",        lambda i: ImageOps.invert(i.convert("RGB"))),
        "grayscale":  ("Converted to greyscale",  lambda i: ImageOps.grayscale(i)),
        "equalize":   ("Histogram equalised",     lambda i: ImageOps.equalize(i.convert("RGB"))),
        "edges":      ("Edge detection",          lambda i: i.convert("RGB").filter(ImageFilter.FIND_EDGES)),
        "enhance":    ("Contrast enhanced",       lambda i: ImageOps.autocontrast(i.convert("RGB"))),
        "red_plane":  ("Red channel only",        lambda i: _single_channel(i, 0)),
        "green_plane":("Green channel only",      lambda i: _single_channel(i, 1)),
        "blue_plane": ("Blue channel only",       lambda i: _single_channel(i, 2)),
    }

    if "all" in modes:
        modes = list(transforms.keys())

    rev_dir = os.path.join(out_dir, "reversed")
    os.makedirs(rev_dir, exist_ok=True)
    stem = Path(image).stem

    for mode in modes:
        if mode not in transforms:
            warn(f"  Unknown transform: {mode}  (choices: {', '.join(transforms)})")
            continue
        label, fn = transforms[mode]
        try:
            result = fn(img)
            out_path = os.path.join(rev_dir, f"{stem}_{mode}.png")
            result.save(out_path)
            ok(f"  {label} → {out_path}")
        except Exception as exc:
            warn(f"  Transform '{mode}' failed: {exc}")

    ok(f"All transforms saved to {rev_dir}/")


def _single_channel(img: "Image.Image", ch: int) -> "Image.Image":
    import numpy as np
    arr = np.array(img.convert("RGB"))
    out = np.zeros_like(arr)
    out[:, :, ch] = arr[:, :, ch]
    return Image.fromarray(out)


# ═════════════════════════════════════════════════════════════════════════════
#  TOOL SELECTION BY IMAGE TYPE
# ═════════════════════════════════════════════════════════════════════════════

TOOL_MAP: dict[str, list[str]] = {
    "JPEG": ["file", "identify", "exiftool", "strings", "xxd", "zbarimg",
             "binwalk", "foremost", "steghide", "stegseek",
             "outguess", "python"],
    "PNG":  ["file", "identify", "exiftool", "strings", "xxd", "zbarimg",
             "pngcheck", "binwalk", "foremost", "zsteg", "python"],
    "BMP":  ["file", "identify", "exiftool", "strings", "xxd",
             "binwalk", "foremost", "zsteg", "steghide", "stegsnow", "python"],
    "GIF":  ["file", "identify", "exiftool", "strings", "xxd", "zbarimg",
             "binwalk", "foremost", "ffmpeg_frames", "python"],
    "TIFF": ["file", "identify", "exiftool", "strings", "xxd",
             "binwalk", "foremost", "python"],
    "WEBP": ["file", "identify", "exiftool", "strings", "xxd", "zbarimg",
             "binwalk", "foremost", "ffmpeg_frames", "python"],
}
# default set for unrecognised types
TOOL_MAP["UNKNOWN"] = ["file", "identify", "exiftool", "strings", "xxd",
                       "binwalk", "foremost", "python"]

TOOL_FN = {
    "file":          run_file,
    "identify":      run_identify,
    "exiftool":      run_exiftool,
    "strings":       run_strings,
    "xxd":           run_xxd,
    "zbarimg":       run_zbarimg,
    "pngcheck":      run_pngcheck,
    "binwalk":       run_binwalk,
    "foremost":      run_foremost,
    "scalpel":       run_scalpel,
    "steghide":      run_steghide,
    "stegseek":      run_stegseek,
    "zsteg":         run_zsteg,
    "outguess":      run_outguess,
    "stegsnow":      run_stegsnow,
    "ffmpeg_frames": run_ffmpeg_frames,
}


# ═════════════════════════════════════════════════════════════════════════════
#  REPORT
# ═════════════════════════════════════════════════════════════════════════════

def write_report(out_dir: str, meta: dict, findings: dict):
    report = {
        "timestamp": datetime.now().isoformat(),
        "image":     meta,
        "findings":  findings,
    }
    path = os.path.join(out_dir, "report.json")
    with open(path, "w") as fh:
        json.dump(report, fh, indent=2, default=str)
    ok(f"\nJSON report → {path}")


# ═════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ═════════════════════════════════════════════════════════════════════════════

def _save(out_dir: str, name: str, content: str):
    with open(os.path.join(out_dir, name), "w", errors="replace") as fh:
        fh.write(content)


def _first_wordlist() -> str | None:
    for p in WORDLIST_PATHS.split(","):
        p = p.strip()
        if os.path.isfile(p):
            return p
    return None


def _list_extracted(out_dir: str):
    section("Extracted files summary")
    extracted = Path(out_dir) / "extracted"
    files = list(extracted.rglob("*"))
    if not files:
        info("  No files extracted"); return
    if RICH:
        t = Table("File", "Size", box=box.SIMPLE)
        for f in sorted(files):
            if f.is_file():
                t.add_row(str(f.relative_to(out_dir)), f"{f.stat().st_size:,} B")
        _con.print(t)
    else:
        for f in sorted(files):
            if f.is_file():
                info(f"  {f.relative_to(out_dir)}  ({f.stat().st_size:,} B)")


# ═════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═════════════════════════════════════════════════════════════════════════════

def main():
    global VERBOSE, OUTPUT_DIR  # noqa: PLW0603

    parser = argparse.ArgumentParser(
        prog="imgforensics",
        description="Digital Image Forensics Toolkit — auto-detects type, runs all applicable tools",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        Examples:
          python imgforensics.py photo.jpg
          python imgforensics.py photo.png --reverse invert,flip_h,lsb
          python imgforensics.py mystery.png --reverse all --verbose
          python imgforensics.py image.bmp --tools zsteg,steghide,strings
          python imgforensics.py photo.jpg --skip steghide,stegseek
        """)
    )
    parser.add_argument("image", nargs="?", help="Path to the image file")
    parser.add_argument(
        "--reverse", "-r", metavar="TRANSFORMS",
        help=("Apply image transforms (comma-separated). "
              "Options: flip_h, flip_v, rotate_90, rotate_180, rotate_270, "
              "invert, grayscale, equalize, edges, enhance, "
              "red_plane, green_plane, blue_plane, all")
    )
    parser.add_argument(
        "--tools", "-t", metavar="TOOLS",
        help="Run only these tools (comma-separated, overrides auto-selection)"
    )
    parser.add_argument(
        "--skip", "-s", metavar="TOOLS",
        help="Skip these tools (comma-separated)"
    )
    parser.add_argument(
        "--output", "-o", metavar="DIR",
        help=f"Output directory (default: {OUTPUT_DIR})"
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Verbose output"
    )
    parser.add_argument(
        "--list-tools", action="store_true",
        help="List all tools and their availability, then exit"
    )
    args = parser.parse_args()

    if args.verbose:
        VERBOSE = True
    if args.output:
        OUTPUT_DIR = args.output

    # ── list tools mode ───────────────────────────────────────────────────
    if args.list_tools:
        all_tools = ["file", "identify", "exiftool", "strings", "xxd",
                     "zbarimg", "pngcheck", "binwalk", "foremost", "scalpel",
                     "steghide", "stegseek", "zsteg", "outguess", "stegsnow",
                     "ffmpeg", "convert"]
        head("Available Tools")
        for t in all_tools:
            p = tool_path(t)
            if p:
                ok(f"  {t:<18} {p}")
            else:
                warn(f"  {t:<18} NOT FOUND")
        sys.exit(0)

    # ── validate input ────────────────────────────────────────────────────
    if not args.image:
        parser.error("the following arguments are required: image")

    if not os.path.isfile(args.image):
        err(f"File not found: {args.image}")
        sys.exit(1)

    if MAX_FILE_SIZE > 0 and os.path.getsize(args.image) > MAX_FILE_SIZE:
        err(f"File exceeds MAX_FILE_SIZE ({MAX_FILE_SIZE}B)")
        sys.exit(1)

    # ── detect type ───────────────────────────────────────────────────────
    img_type, mime = detect_type(args.image)
    out_dir = make_output_dir(args.image)

    head(f"Image Forensics — {Path(args.image).name}")
    info(f"Type    : {img_type}  ({mime})")
    info(f"Output  : {out_dir}")

    hashes = file_hashes(args.image)
    info(f"MD5     : {hashes['md5']}")
    info(f"SHA256  : {hashes['sha256']}")

    meta = {
        "path":     os.path.abspath(args.image),
        "size":     os.path.getsize(args.image),
        "type":     img_type,
        "mime":     mime,
        "hashes":   hashes,
    }

    # ── select tools ──────────────────────────────────────────────────────
    if args.tools:
        selected = [t.strip() for t in args.tools.split(",")]
    else:
        selected = TOOL_MAP.get(img_type, TOOL_MAP["UNKNOWN"])

    skip = set()
    if args.skip:
        skip = {t.strip() for t in args.skip.split(",")}

    selected = [t for t in selected if t not in skip]
    info(f"Tools   : {', '.join(selected)}\n")

    # ── run tools ─────────────────────────────────────────────────────────
    findings: dict = {}
    for tool_name in selected:
        if tool_name == "python":
            findings["python"] = run_python_analysis(args.image, out_dir, img_type)
        elif tool_name in TOOL_FN:
            findings[tool_name] = TOOL_FN[tool_name](args.image, out_dir)
        else:
            warn(f"Unknown tool requested: {tool_name}")

    # ── image transforms ──────────────────────────────────────────────────
    if args.reverse:
        modes = [m.strip() for m in args.reverse.split(",")]
        reverse_image(args.image, out_dir, modes)

    # ── summary ───────────────────────────────────────────────────────────
    _list_extracted(out_dir)
    write_report(out_dir, meta, findings)

    section("Done")
    ok(f"Analysis complete. Results saved to: {out_dir}")


if __name__ == "__main__":
    main()
