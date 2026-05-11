# elf_runtime_info.py

Extract useful runtime and reversing information from ELF binaries.

## Features

* Architecture detection
* Endianness detection
* Entry point extraction
* LOAD segment parsing
* PIE / NX / RELRO detection
* Stripped binary detection
* Shared library extraction
* Virtual address ↔ file offset conversion

---

## Requirements

```bash id="k5wx5m"
sudo apt install binutils
```

---

## Usage

### Basic Info

```bash id="42hy1f"
python3 elf_runtime_info.py -b ./usr/sbin/uhttpd
```

### Using Custom readelf

```bash id="pajw4n"
python3 elf_runtime_info.py \
    -b ./usr/sbin/uhttpd \
    --readelf /path/to/mips-readelf
```

### Convert Virtual Address → File Offset

```bash id="zq9v6r"
python3 elf_runtime_info.py \
    -b ./usr/sbin/uhttpd \
    --vaddr 0x00403884
```

### Convert File Offset → Virtual Address

```bash id="7lq7m5"
python3 elf_runtime_info.py \
    -b ./usr/sbin/uhttpd \
    --offset 0x3884
```

---

## Example Output

```text id="ukvwce"
Architecture   : 32-bit
Endianness     : Big
Entry Point    : 0x402870
Machine        : MIPS R3000
PIE            : Disabled
NX             : Disabled
RELRO          : Full
Stripped       : Yes
```

Useful for:

* Firmware reversing
* AFL++ / QEMU fuzzing
* Runtime rebasing
* Embedded binary analysis
