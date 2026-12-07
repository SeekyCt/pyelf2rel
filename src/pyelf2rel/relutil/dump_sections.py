import json
from argparse import ArgumentParser, Namespace
from enum import StrEnum
from pathlib import Path
from sys import stdout
from typing import Any, NotRequired, TypedDict, cast

import yaml
from typing_extensions import override

from pyelf2rel.dol import DolHeader
from pyelf2rel.rel import RelHeader, RelSectionInfo
from pyelf2rel.relutil.subcommand import SubCommand


class HexInt(int):
    pass


def represent_hexint(dumper: yaml.representer.BaseRepresenter, value: HexInt) -> yaml.ScalarNode:
    return dumper.represent_scalar("tag:yaml.org,2002:int", hex(value))


yaml.SafeDumper.add_representer(HexInt, represent_hexint)


class OutputFormat(StrEnum):
    JSON = "json"
    YAML = "yaml"


class RelSectionDesc(TypedDict):
    offset: int
    length: int
    executable: NotRequired[bool]
    address: NotRequired[int]


class RelModuleDesc(TypedDict):
    name: str
    module_id: int
    sections: list[RelSectionDesc]
    base_address: NotRequired[int]
    bss_address: NotRequired[int]


class DumpSections(SubCommand):
    @classmethod
    @override
    def get_name(cls):
        return "dump-sections"

    @classmethod
    @override
    def register(cls, parser: ArgumentParser):
        parser.add_argument(
            "--format", "-f", type=OutputFormat, choices=OutputFormat, default=OutputFormat.YAML
        )
        parser.add_argument(
            "--linked",
            "-l",
            nargs=3,
            action="append",
            metavar=("PATH", "BASE_ADDRESS", "BSS_ADDRESS"),
        )
        parser.add_argument(
            "--unlinked",
            "-u",
            action="append",
            type=Path,
        )

    def _dump_dol(
        self, path: Path, base_addr: int | None = None, bss_addr: int | None = None
    ) -> RelModuleDesc:
        with path.open("rb") as f:
            header = DolHeader.from_binary(f)

        sections = [
            (section_offset, section_address, section_length)
            for section_offset, section_address, section_length in zip(
                header.section_offsets,
                header.section_addresses,
                header.section_lengths,
                strict=True,
            )
            if section_offset != 0
        ]

        # Add BSS
        bss_sections: list[tuple[int, int, int]] = []
        bss_addr = header.bss_address
        bss_end = bss_addr + header.bss_length
        bss_sections = []
        for _, addr, length in sections:
            if bss_addr <= addr <= bss_end:
                if addr > bss_addr:
                    bss_sections.append((0, bss_addr, addr - bss_addr))
                bss_addr = addr + length
                if bss_addr >= bss_end:
                    break
        sections.extend(bss_sections)

        # Add OSGlobals
        sections.append((0, 0x8000_0000, 0x3200))

        # Add Broadway hardware registers
        sections.append((0, 0xCC00_0000, 0x8004))

        # Add Hollywood hardware registers
        sections.append((0, 0xCD00_0000, 0x8000))

        ret: RelModuleDesc = {
            "name": path.name,
            "module_id": 0,
            "sections": [
                {
                    "offset": HexInt(section_offset),
                    "address": HexInt(section_address),
                    "length": HexInt(section_length),
                }
                for section_offset, section_address, section_length in sections
            ],
        }
        if base_addr is not None and bss_addr is not None:
            ret["base_address"] = HexInt(base_addr)
            ret["bss_address"] = HexInt(bss_addr)
        return ret

    def _dump_rel(
        self, path: Path, base_addr: int | None = None, bss_addr: int | None = None
    ) -> RelModuleDesc:
        def dump_section(section: RelSectionInfo) -> RelSectionDesc:
            nonlocal bss_addr

            ret: RelSectionDesc = {
                "offset": HexInt(section.offset & ~1),
                "length": HexInt(section.length),
                "executable": section.offset & 1 != 0,
            }
            if base_addr is not None and bss_addr is not None:
                if ret["offset"] != 0:
                    ret["address"] = HexInt(base_addr + ret["offset"])
                elif ret["length"] != 0:
                    ret["address"] = HexInt(bss_addr)
                    bss_addr += ret["length"]
            return ret

        with path.open("rb") as f:
            header = RelHeader.from_binary(f)
            sections = RelSectionInfo.from_binary(f, header.num_sections)
        ret: RelModuleDesc = {
            "name": path.name,
            "module_id": int(header.module_id),
            "sections": [dump_section(section) for section in sections],
        }
        if base_addr is not None and bss_addr is not None:
            ret["base_address"] = HexInt(base_addr)
            ret["bss_address"] = HexInt(bss_addr)
        return ret

    def _dump(
        self, path: Path, base_addr: int | None = None, bss_addr: int | None = None
    ) -> RelModuleDesc:
        match path.suffix:
            case ".dol":
                return self._dump_dol(path)
            case _:
                return self._dump_rel(path, base_addr, bss_addr)

    @override
    def run(self, args: Namespace):
        unlinked = cast("Any", args.unlinked or [])
        linked = cast("Any", args.linked or [])

        out: list[RelModuleDesc] = [self._dump(path) for path in unlinked]
        for path_str, base_addr, bss_addr in linked:
            path = Path(path_str)
            out.append(self._dump(path, int(base_addr, 16), int(bss_addr, 16)))

        out_format = cast("OutputFormat", args.format)
        match out_format:
            case OutputFormat.JSON:
                stdout.write(json.dumps(out))
            case OutputFormat.YAML:
                stdout.write(yaml.safe_dump(out, sort_keys=False))
