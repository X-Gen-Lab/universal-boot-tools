"""Validate a public board assembly and emit synchronized device and host inputs."""
import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEVICES = ROOT / "ports/vendor/stm32/devices"
BOARD_DEVICE = {
    "nucleo-f103rb": "stm32f103rbt6",
    "stm32f407g-disc1": "stm32f407vgt6",
}
BOARD_FIELDS = {
    "schema", "board", "device", "vendor_id", "product_id", "component_id",
    "hardware_revision", "strategy", "max_attempts", "envelope_size", "partitions",
}
REQUIRED = {"boot", "state0", "state1", "primary"}
ROOT_BANKS = {"root_state0", "root_state1", "stage1a", "stage1b", "root_floor", "stage1_staging"}
STRATEGIES = {"direct", "copy", "swap", "xip"}


def read_toml(path):
    with Path(path).open("rb") as stream:
        return tomllib.load(stream)


def number(value, name, low=0, high=0xffffffff):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")
    return value


def validate(assembly, device):
    if set(assembly) != BOARD_FIELDS or type(assembly.get("schema")) is not int or assembly["schema"] != 1:
        raise ValueError("invalid board schema or unexpected field")
    if BOARD_DEVICE.get(assembly["board"]) != assembly["device"]:
        raise ValueError("board and device do not match an audited port")
    for key in ("vendor_id", "product_id", "component_id", "hardware_revision"):
        number(assembly[key], key)
    number(assembly["max_attempts"], "max_attempts", 1, 255)
    header = number(assembly["envelope_size"], "envelope_size", 512, 1024)
    if header % device["vector_alignment"]:
        raise ValueError("payload does not meet VTOR alignment")
    ends = [0]
    for count, size in device["sector_runs"]:
        for _ in range(number(count, "sector count", 1, 1024)):
            ends.append(ends[-1] + number(size, "sector size", 1))
    if ends[-1] > 0x100000000 - device["flash_base"]:
        raise ValueError("physical address overflow")
    strategy = assembly["strategy"]
    parts = assembly["partitions"]
    if strategy not in STRATEGIES or not isinstance(parts, dict):
        raise ValueError("invalid strategy or partitions")
    names = set(parts)
    if (not REQUIRED <= names or names - REQUIRED - ROOT_BANKS - {"secondary", "scratch", "reserved"} or
            (names & ROOT_BANKS and not ROOT_BANKS <= names)):
        raise ValueError("unknown or missing partition")
    if strategy != "direct" and "secondary" not in names or strategy == "swap" and "scratch" not in names:
        raise ValueError("missing strategy workspace")
    geometry = {}
    ranges = []
    for name, extent in parts.items():
        if type(extent) is not list or len(extent) != 2:
            raise ValueError(f"{name}: expected [offset, size]")
        start = number(extent[0], name)
        length = number(extent[1], name, 1)
        finish = start + length
        if start not in ends or finish not in ends:
            raise ValueError(f"{name}: invalid erase sector boundary")
        inner = ends[ends.index(start):ends.index(finish) + 1]
        geometry[name] = [y - x for x, y in zip(inner, inner[1:])]
        ranges.append((start, finish))
        if "state" in name and (len(inner) != 2 or length < 544 + device["program_unit"]):
            raise ValueError(f"{name}: journal needs one sufficiently large independent sector")
    next_offset = 0
    for start, finish in sorted(ranges):
        if start != next_offset:
            raise ValueError("partitions overlap or leave unclassified flash")
        next_offset = finish
    if next_offset != ends[-1] or parts["boot"][0] != 0:
        raise ValueError("boot must start at reset and all flash must be classified")
    if any(parts[n][1] <= header for n in names & {"primary", "secondary", "stage1a", "stage1b"}):
        raise ValueError("no payload space remains after the envelope")
    if strategy in {"copy", "xip"} and parts["secondary"][1] < parts["primary"][1]:
        raise ValueError("secondary cannot hold the advertised primary capacity")
    if strategy == "swap" and (geometry["primary"] != geometry["secondary"]
                               or geometry["scratch"][0] < max(geometry["primary"])):
        raise ValueError("swap requires matching sectors and a sufficiently large scratch sector")
    addresses = {}
    for name in sorted(names & {"primary", "secondary", "stage1a", "stage1b"}):
        link = "primary" if name == "secondary" and strategy != "xip" else name
        addresses[name] = device["flash_base"] + parts[link][0] + header
    return {**assembly, "total_flash": ends[-1], "flash_base": device["flash_base"],
            "sram_base": device["sram_base"], "sram_size": device["sram_size"],
            "program_unit": device["program_unit"], "cpu": device["cpu"],
            "sector_boundaries": ends, "addresses": addresses,
            "boot_version": (ROOT / "VERSION").read_text().strip()}


def linker(origin, length, model):
    # Shared across Stage 0, Stage 1 and APP. A fixed NOLOAD mailbox survives
    # the jump; reserving it in all images also prevents stack clobber.
    return f"""ENTRY(Reset_Handler)
MEMORY {{
    FLASH (rx) : ORIGIN = {origin:#x}, LENGTH = {length:#x}
    RAM (rwx) : ORIGIN = {model['sram_base']:#x}, LENGTH = {model['sram_size'] - 2048:#x}
    ROOTRAM (rwx) : ORIGIN = {model['sram_base'] + model['sram_size'] - 2048:#x}, LENGTH = 1024
    MAIL (rw) : ORIGIN = {model['sram_base'] + model['sram_size'] - 1024:#x}, LENGTH = 1024
}}
SECTIONS {{
    .vectors : {{ KEEP(*(.vectors)) }} > FLASH
    .uff_id ORIGIN(FLASH) + 0x200 : {{ KEEP(*(.uff_identity)) }} > FLASH
    .root_api ORIGIN(FLASH) + 0x240 : {{ KEEP(*(.uff_root_api)) }} > FLASH
    .text : {{ *(.text*) *(.rodata*) . = ALIGN(4); }} > FLASH
    .ARM.exidx : {{ *(.ARM.exidx*) }} > FLASH
    .data : {{
        . = ALIGN(4); _sdata = .; *(.ramfunc*) *(.data*) . = ALIGN(4); _edata = .;
    }} > RAM AT > FLASH
    _sidata = LOADADDR(.data);
    .rootpulse : {{ _sroot = .; *(.rootpulse*) . = ALIGN(4); _eroot = .; }} > ROOTRAM AT > FLASH
    _siroot = LOADADDR(.rootpulse);
    .bss (NOLOAD) : {{
        . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .;
    }} > RAM
    .mail (NOLOAD) : {{ KEEP(*(.uff_mailbox)) }} > MAIL
    _estack = ORIGIN(ROOTRAM);
    ASSERT(_estack - _ebss >= 4096, "boot/app requires a minimum 4 KiB stack reserve")
    ASSERT(ADDR(.vectors) == ORIGIN(FLASH), "vector offset does not match the profile")
    /DISCARD/ : {{ *(.comment) *(.note*) }}
}}
"""


def validate_key(key):
    if len(key) != 65 or key[0] != 4:
        raise ValueError("expected a 65-byte uncompressed P-256 SEC1 public key")
    prefix = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
    check = subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-pubcheck", "-noout"],
                           input=prefix + key, capture_output=True)
    if check.returncode:
        raise ValueError("OpenSSL rejected the P-256 public key")


def build_identity(profile, key, key_id):
    stable = {name: value for name, value in profile.items() if name != "boot_version"}
    binding = json.dumps({**stable, "public_key_sec1": key.hex(), "key_id": key_id},
                         sort_keys=True, separators=(",", ":")).encode("ascii")
    return b"UFFID1\x00\x00" + hashlib.sha256(binding).digest()


def render(profile, dev, key, key_id, root_key, root_key_id):
    parts = profile["partitions"]
    flash = profile["flash_base"]
    header_size = profile["envelope_size"]
    identity = ", ".join(f"0x{x:02x}" for x in build_identity(profile, key, key_id))
    trusted = ", ".join(f"0x{v:02x}" for v in key)
    hdr = f"""/* Generated from the board assembly. */
#ifndef UFF_GENERATED_BOARD_H
#define UFF_GENERATED_BOARD_H
#include "uff/update.h"
#define UFF_BOARD_{dev['family'].upper()} 1
#define UFF_BOARD_FLASH_BASE {flash:#x}u
#define UFF_BOARD_FLASH_SIZE {profile['total_flash']:#x}u
#define UFF_BOARD_RAM_BASE {dev['sram_base']:#x}u
#define UFF_BOARD_RAM_SIZE {dev['sram_size']:#x}u
#define UFF_BOARD_STACK_RAM_SIZE {dev['sram_size'] - 2048:#x}u
#define UFF_BOARD_PROGRAM_UNIT {dev['program_unit']}u
#define UFF_BOARD_ALIGNMENT {dev['vector_alignment']}u
#define UFF_BOARD_IRQ_BANKS {dev['irq_banks']}u
#define UFF_BOARD_HSI {dev['hsi_hz']}u
#define UFF_BOARD_ENVELOPE {header_size}u
#define UFF_BOARD_BOOT_END {parts['boot'][1]:#x}u
#define UFF_BOARD_TWO_STAGE {int('stage1a' in parts)}
/* Derived region indices for the physical controller's second bounds check. */
extern const uff_partition_t* const uff_board_app_writable[];
extern const size_t uff_board_app_writable_count;
extern const uff_storage_t uff_board_flash;
extern const uff_engine_config_t uff_board_engine;
extern const uff_image_key_t uff_board_key;
"""
    if root_key is not None:
        hdr += "extern const uff_image_key_t uff_board_root_key;\n"
    for name, (offset, size) in parts.items():
        hdr += (f"#define UFF_BOARD_{name.upper()}_ADDR {flash + offset:#x}u\n"
                f"#define UFF_BOARD_{name.upper()}_SIZE {size:#x}u\n"
                f"extern const uff_partition_t uff_board_{name};\n")
    hdr += "#endif\n"
    src = ['/* Generated board assembly. */', '#include "board_config.h"',
           '#include "stm32_port.h"',
           f'__attribute__((used,section(".uff_identity"))) const uint8_t uff_board_identity[] = {{{identity}}};',
           f'const uff_image_key_t uff_board_key = {{{key_id}u, {{{trusted}}}, false}};',
           "const uff_storage_t uff_board_flash = {",
           "    &uff_stm32_flash_ops, NULL,",
           "    {UFF_BOARD_FLASH_SIZE, UFF_BOARD_PROGRAM_UNIT, 0xff, true, true, false}};"]
    if root_key is not None:
        encoded = ", ".join(f"0x{b:02x}" for b in root_key)
        src.append(f"const uff_image_key_t uff_board_root_key = {{{root_key_id}u, {{{encoded}}}, false}};")
    for name, (start, length) in parts.items():
        flags = ("UFF_PARTITION_PROTECTED" if name in {"boot", "reserved", "stage1a", "stage1b", "root_state0", "root_state1", "root_floor", "stage1_staging"}
                 else "UFF_PARTITION_WRITABLE | UFF_PARTITION_STATE" if name.startswith("state")
                 else "UFF_PARTITION_WRITABLE")
        src.append(f"const uff_partition_t uff_board_{name} = "
                   f"{{&uff_board_flash, {start:#x}u, {length:#x}u, {flags}}};")
    writable = [n for n in parts if n in {"state0", "state1", "primary", "secondary", "scratch"}]
    src += ["const uff_partition_t* const uff_board_app_writable[] = {" +
            ", ".join(f"&uff_board_{n}" for n in writable) + "};",
            "const size_t uff_board_app_writable_count =",
            "    sizeof(uff_board_app_writable) / sizeof(uff_board_app_writable[0]);"]
    src += ["static const uff_partition_t* const partitions[] = {" +
            ", ".join(f"&uff_board_{n}" for n in parts) + "};",
            "static const uff_slot_t slots[] = {"]
    for name in ("primary", "secondary", "scratch"):
        if name in parts:
            src += [f"    {{UFF_SLOT_{name.upper()}, &uff_board_{name}}},"]
    sec = flash + parts["secondary"][0] if "secondary" in parts else 0
    src += ["};", "static const uff_layout_t layout = {partitions, sizeof(partitions) / sizeof(partitions[0]),",
            "                                    slots, sizeof(slots) / sizeof(slots[0])};",
            "const uff_engine_config_t uff_board_engine = {", "    .layout = &layout,",
            "    .state = {{&uff_board_state0, &uff_board_state1}},",
            f"    .policy = {{ .vendor_id = {profile['vendor_id']}u, .product_id = {profile['product_id']}u,",
            f"        .component_id = {profile['component_id']}u, .hardware_revision = {profile['hardware_revision']}u,",
            f'        .boot_version = "{profile["boot_version"]}", .kind = UFF_IMAGE_APP,',
            "        .keys = &uff_board_key, .key_count = 1 },",
            f"    .strategy = UFF_INSTALL_{profile['strategy'].upper()}, .max_attempts = {profile['max_attempts']}u,",
            "    .required_envelope_size = UFF_BOARD_ENVELOPE,",
            "    .validate_entry = uff_stm32_validate_image,",
            f"    .slot_base = {{{flash + parts['primary'][0]:#x}u, {sec:#x}u}}", "};"]
    runs = ", ".join(f"{{{n}u, {s:#x}u}}" for n, s in dev["sector_runs"])
    hdr = hdr.replace("#endif\n", f"#define UFF_BOARD_SECTOR_RUNS {runs}\n#endif\n")
    outputs = {"board_config.h": hdr, "board_config.c": "\n".join(src) + "\n",
               "host.json": json.dumps({**profile, "key_id": key_id}, indent=2) + "\n",
               "boot.ld": linker(flash, parts["boot"][1], profile)}
    for role in ("primary", "secondary", "stage1a", "stage1b"):
        if role in profile["addresses"]:
            filename = {"primary": "app", "secondary": "app_b"}.get(role, role) + ".ld"
            outputs[filename] = linker(profile["addresses"][role], parts[role][1] - header_size, profile)
    return outputs


def inputs(path, key, key_id, root_key=None, root_key_id=None):
    assembly = read_toml(path)
    device_name = assembly.get("device", "")
    if device_name not in BOARD_DEVICE.values():
        raise ValueError("device has no checked reference port")
    dev = read_toml(DEVICES / (device_name + ".toml"))
    profile = validate(assembly, dev)
    number(key_id, "key_id", 1)
    validate_key(key)
    if "stage1a" in profile["partitions"]:
        if root_key is None or root_key == key:
            raise ValueError("the two-stage profile requires a distinct Stage 1 signer")
        number(root_key_id, "root_key_id", 1)
        validate_key(root_key)
        profile["root_key_id"] = root_key_id
        profile["root_public_sha256"] = hashlib.sha256(root_key).hexdigest()
    elif root_key is not None or root_key_id is not None:
        raise ValueError("this profile has no separately signed Stage 1")
    return profile, dev


def generate(path, out, key, key_id, root_key=None, root_key_id=None):
    profile, dev = inputs(path, key, key_id, root_key, root_key_id)
    outputs = render(profile, dev, key, key_id, root_key, root_key_id)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    # Build all content first. Do not leave previous-profile linker scripts in
    # a reused directory if the set of slots changed.
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        for name, value in outputs.items():
            (Path(tmp) / name).write_text(value)
        for name in outputs:
            os.replace(Path(tmp) / name, out / name)
    for old in {"app_b.ld", "stage1a.ld", "stage1b.ld"} - outputs.keys():
        (out / old).unlink(missing_ok=True)
    return profile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    parser.add_argument("--key-id", required=True, type=lambda s: int(s, 0))
    parser.add_argument("--root-public-key", type=Path)
    parser.add_argument("--root-key-id", type=lambda s: int(s, 0))
    args = parser.parse_args()
    try:
        generate(args.board, args.out, args.public_key.read_bytes(), args.key_id,
                 args.root_public_key.read_bytes() if args.root_public_key else None, args.root_key_id)
    except (OSError, ValueError, KeyError, TypeError) as err:
        parser.exit(2, f"{err}\n")


if __name__ == "__main__":
    main()
