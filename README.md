# imgforensics — Digital Image Forensics Toolkit

Automated image forensics CLI for CTF / penetration-testing.  
Auto-detects image type, runs every applicable tool, extracts hidden files,
and can apply a suite of image-transform / reverse operations.

## Quick start

```bash
# 1. Create venv and install Python deps
./setup.sh

# 2. Activate
source venv/bin/activate

# 3. Run
python imgforensics.py photo.jpg
```

## Tools integrated

| Tool | Purpose | Formats |
|------|---------|---------|
| `file` | Magic-byte type detection | All |
| `identify` | ImageMagick detailed info | All |
| `exiftool` | EXIF / metadata extraction | All |
| `strings` | Printable string extraction | All |
| `xxd` | Hex dump (first 512 B) | All |
| `zbarimg` | QR / barcode detection | All |
| `binwalk` | Embedded file scan + extract | All |
| `foremost` | File carving | All |
| `scalpel` | File carving (alt) | All |
| `steghide` | LSB steganography extract | JPEG, BMP |
| `stegseek` | steghide brute-force cracker | JPEG, BMP |
| `zsteg` | LSB steganography detect | PNG, BMP |
| `outguess` | JPEG steganography | JPEG |
| `stegsnow` | Whitespace steganography | BMP |
| `pngcheck` | PNG chunk integrity | PNG |
| `ffmpeg` | Frame extraction | GIF, WEBP |
| Python/PIL | LSB chi², alpha, histogram, ICC | All |

## Usage

```
python imgforensics.py <image> [options]

Positional:
  image                 Path to image file

Options:
  -r, --reverse MODES   Comma-separated transforms:
                          flip_h, flip_v, rotate_90, rotate_180, rotate_270,
                          invert, grayscale, equalize, edges, enhance,
                          red_plane, green_plane, blue_plane, all
  -t, --tools TOOLS     Run only specific tools (overrides auto-selection)
  -s, --skip  TOOLS     Skip specific tools
  -o, --output DIR      Output directory (default: ./forensics_output)
  -v, --verbose         Verbose output
      --list-tools      Show tool availability and exit
```

## Examples

```bash
# Full auto-analysis
python imgforensics.py challenge.png

# Reverse + invert suspicious image
python imgforensics.py steg.png --reverse invert,flip_h,edges

# All transforms
python imgforensics.py photo.jpg --reverse all

# Only run specific tools
python imgforensics.py image.bmp --tools zsteg,steghide,strings

# Skip slow brute-force
python imgforensics.py photo.jpg --skip stegseek

# Check which tools are installed
python imgforensics.py --list-tools
```

## Output layout

```
forensics_output/<stem>_<timestamp>/
├── report.json          # JSON summary of all findings
├── *.txt                # Per-tool output files
├── extracted/           # Hidden / carved files
│   ├── binwalk/
│   ├── foremost/
│   ├── lsb_plane.png
│   ├── alpha_channel.png
│   ├── zsteg_*.bin
│   ├── steghide_out.bin
│   └── stegseek_out.bin
└── reversed/            # Transformed image variants
    ├── <stem>_invert.png
    └── ...
```

## Configuration (.env)

```ini
OUTPUT_DIR=./forensics_output
WORDLIST_PATHS=/usr/share/wordlists/rockyou.txt
STEGHIDE_PASSPHRASE=
BINWALK_DEPTH=8
TOOL_TIMEOUT=60
ZSTEG_BITS=1,2,3,4
VERBOSE=false
```

## Install missing tools (Kali)

```bash
sudo apt-get install -y \
  pngcheck foremost scalpel outguess stegsnow ffmpeg \
  ruby && gem install zsteg
```
