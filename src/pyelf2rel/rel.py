"""
REL file format constants and structures
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, unique
from struct import Struct
from typing import BinaryIO, ClassVar, Self


@dataclass(frozen=True, eq=True, order=True)
class RelModuleId:
    _value: int

    def __index__(self):
        return self._value

    def __str__(self):
        return str(self._value)


@dataclass(frozen=True, eq=True, order=True)
class RelSectionId:
    _value: int

    def __index__(self):
        return self._value

    def __str__(self):
        return str(self._value)


@dataclass(frozen=True)
class RelSymbol:
    """Container for a symbol in a rel file"""

    module_id: RelModuleId
    section_id: RelSectionId
    offset: int
    name: str


@dataclass(frozen=True)
class RelSectionInfo:
    """Container for a section info table entry"""

    STRUCT: ClassVar[Struct] = Struct(">2I")

    offset: int
    length: int
    executable: bool

    def to_binary(self) -> bytes:
        """Gets the binary representation of the struct"""

        mask = 1 if self.executable else 0
        return self.STRUCT.pack(self.offset | mask, self.length)

    @classmethod
    def from_binary(cls, data: BinaryIO, length: int) -> list[Self]:
        ret: list[Self] = []
        for _ in range(length):
            offset, length = cls.STRUCT.unpack(data.read(cls.STRUCT.size))
            executable = (offset & 1) != 0
            ret.append(cls(offset, length, executable))

        return ret

    @classmethod
    def binary_size(cls, length: int) -> int:
        """Gets the size of a section info table in bytes"""

        return cls.STRUCT.size * length


@unique
class RelType(IntEnum):
    """Types of RelReloc"""

    NONE = 0
    ADDR32 = 1
    ADDR24 = 2
    ADDR16 = 3
    ADDR16_LO = 4
    ADDR16_HI = 5
    ADDR16_HA = 6
    ADDR14 = 7
    ADDR14_BRTAKEN = 8
    ADDR14_BRNTAKEN = 9
    REL24 = 10
    REL14 = 11
    REL14_BRTAKEN = 12
    REL14_BRNTAKEN = 13
    GOT16 = 14
    GOT16_LO = 15
    GOT16_HI = 16
    GOT16_HA = 17
    PLTREL24 = 18
    COPY = 19
    GLOB_DAT = 20
    JMP_SLOT = 21
    RELATIVE = 22
    LOCAL24PC = 23
    UADDR32 = 24
    UADDR16 = 25
    REL32 = 26
    PLT32 = 27
    PLTREL32 = 28
    PLT16_LO = 29
    PLT16_HI = 30
    PLT16_HA = 31
    SECTOFF = 33
    SECTOFF_LO = 34
    SECTOFF_HI = 35
    SECTOFF_HA = 36
    ADDR30 = 37
    TLS = 67
    DTPMOD32 = 68
    TPREL16 = 69
    TPREL16_LO = 70
    TPREL16_HI = 71
    TPREL16_HA = 72
    TPREL32 = 73
    DTPREL16 = 74
    DTPREL16_LO = 75
    DTPREL16_HI = 76
    DTPREL16_HA = 77
    DTPREL32 = 78
    GOT_TLSGD16 = 79
    GOT_TLSGD16_LO = 80
    GOT_TLSGD16_HI = 81
    GOT_TLSGD16_HA = 82
    GOT_TLSLD16 = 83
    GOT_TLSLD16_LO = 84
    GOT_TLSLD16_HI = 85
    GOT_TLSLD16_HA = 86
    GOT_TPREL16 = 87
    GOT_TPREL16_LO = 88
    GOT_TPREL16_HI = 89
    GOT_TPREL16_HA = 90
    GOT_DTPREL16 = 91
    GOT_DTPREL16_LO = 92
    GOT_DTPREL16_HI = 93
    GOT_DTPREL16_HA = 94
    TLSGD = 95
    TLSLD = 96
    EMB_NADDR32 = 101
    EMB_NADDR16 = 102
    EMB_NADDR16_LO = 103
    EMB_NADDR16_HI = 104
    EMB_NADDR16_HA = 105
    EMB_SDAI16 = 106
    EMB_SDA2I16 = 107
    EMB_SDA2REL = 108
    EMB_SDA21 = 109
    EMB_MRKREF = 110
    EMB_RELSEC16 = 111
    EMB_RELST_LO = 112
    EMB_RELST_HI = 113
    EMB_RELST_HA = 114
    EMB_BIT_FLD = 115
    EMB_RELSDA = 116

    RVL_NONE = 201
    RVL_SECT = 202
    RVL_STOP = 203


@dataclass(frozen=True)
class RelReloc:
    """Container for one relocation"""

    STRUCT: ClassVar[Struct] = Struct(">HBBI")

    target_module: RelModuleId
    offset: int
    t: RelType
    section: RelSectionId
    addend: int

    MAX_DELTA = 0xFFFF

    def to_binary(self, relative_offset: int) -> bytes:
        """Gets the binary representation of the relocation"""

        return self.encode_reloc(relative_offset, self.t, self.section, self.addend)

    @classmethod
    def encode_reloc(cls, relative_offset: int, t: RelType, section: RelSectionId, addend: int):
        """Gets the binary representation of a relocation"""

        # Rel relocs may use negative addends, but dol relocs can also use addends >0x8000_0000
        addend &= 0xFFFF_FFFF

        return cls.STRUCT.pack(relative_offset, t, section, addend)

    @classmethod
    def encode_section(cls, section_id: RelSectionId, relocs: list[RelReloc]) -> bytes:
        """Converts a list of relocations in a section to binary"""

        dat = bytearray()
        dat.extend(cls.encode_reloc(0, RelType.RVL_SECT, section_id, 0))
        offs = 0
        for rel in relocs:
            delta = rel.offset - offs

            # Use nops to get delta in range
            while delta > cls.MAX_DELTA:
                dat.extend(cls.encode_reloc(cls.MAX_DELTA, RelType.RVL_NONE, RelSectionId(0), 0))
                delta -= cls.MAX_DELTA

            dat.extend(rel.to_binary(delta))

            # Move to new offset
            offs = rel.offset

        return bytes(dat)


@dataclass(frozen=True)
class RelImp:
    """Container for an imp table entry"""

    STRUCT: ClassVar[Struct] = Struct(">2I")

    module_id: RelModuleId
    offset: int

    def to_binary(self) -> bytes:
        return self.STRUCT.pack(self.module_id, self.offset)

    @classmethod
    def binary_size(cls, length: int) -> int:
        return length * cls.STRUCT.size


@dataclass(frozen=True)
class RelHeader:
    """Container for the rel header struct"""

    HEADER_STRUCT: ClassVar[Struct] = Struct(">12I4B3I")
    ALIGN_STRUCT: ClassVar[Struct] = Struct(">2I")
    FIX_SIZE_STRUCT: ClassVar[Struct] = Struct(">I")

    module_id: RelModuleId  # u32
    next_rel: int  # u32
    prev_rel: int  # u32
    num_sections: int  # u32
    section_info_offset: int  # u32
    name_offset: int  # u32
    name_size: int  # u32
    version: int  # u32
    bss_size: int  # u32
    rel_offset: int  # u32
    imp_offset: int  # u32
    imp_size: int  # u32
    prolog_section: int  # u8
    epilog_section: int  # u8
    unresolved_section: int  # u8
    bss_section: int  # u8
    prolog: int  # u32
    epilog: int  # u32
    unresolved: int  # u32

    # v2
    align: int | None  # u32
    bss_align: int | None  # u32
    ALIGN_MIN_VER = 2

    # v3
    fix_size: int | None  # u32
    FIX_SIZE_MIN_VER = 3

    def to_binary(self) -> bytes:
        """Gets the binary representaiton of the header"""

        dat = self.HEADER_STRUCT.pack(
            self.module_id,
            self.next_rel,
            self.prev_rel,
            self.num_sections,
            self.section_info_offset,
            self.name_offset,
            self.name_size,
            self.version,
            self.bss_size,
            self.rel_offset,
            self.imp_offset,
            self.imp_size,
            self.prolog_section,
            self.epilog_section,
            self.unresolved_section,
            self.bss_section,
            self.prolog,
            self.epilog,
            self.unresolved,
        )

        if self.version >= self.ALIGN_MIN_VER:
            dat += self.ALIGN_STRUCT.pack(
                self.align,
                self.bss_align,
            )

        if self.version >= self.FIX_SIZE_MIN_VER:
            dat += self.FIX_SIZE_STRUCT.pack(self.fix_size)

        return dat

    @classmethod
    def from_binary(cls, data: BinaryIO) -> Self:
        (
            module_id,
            next_rel,
            prev_rel,
            num_sections,
            section_info_offset,
            name_offset,
            name_size,
            version,
            bss_size,
            rel_offset,
            imp_offset,
            imp_size,
            prolog_section,
            epilog_section,
            unresolved_section,
            bss_section,
            prolog,
            epilog,
            unresolved,
        ) = cls.HEADER_STRUCT.unpack(data.read(cls.HEADER_STRUCT.size))

        if version >= RelHeader.ALIGN_MIN_VER:
            (align, bss_align) = cls.ALIGN_STRUCT.unpack(data.read(cls.ALIGN_STRUCT.size))
        else:
            (align, bss_align) = (None, None)

        if version >= RelHeader.FIX_SIZE_MIN_VER:
            (fix_size,) = cls.FIX_SIZE_STRUCT.unpack(data.read(cls.FIX_SIZE_STRUCT.size))
        else:
            fix_size = None

        return cls(
            module_id,
            next_rel,
            prev_rel,
            num_sections,
            section_info_offset,
            name_offset,
            name_size,
            version,
            bss_size,
            rel_offset,
            imp_offset,
            imp_size,
            prolog_section,
            epilog_section,
            unresolved_section,
            bss_section,
            prolog,
            epilog,
            unresolved,
            align,
            bss_align,
            fix_size,
        )

    @classmethod
    def binary_size(cls, version: int) -> int:
        """Calculates the binary size of the struct"""

        size = cls.HEADER_STRUCT.size

        if version >= cls.ALIGN_MIN_VER:
            size += cls.ALIGN_STRUCT.size

        if version >= cls.FIX_SIZE_MIN_VER:
            size += cls.FIX_SIZE_STRUCT.size

        return size
