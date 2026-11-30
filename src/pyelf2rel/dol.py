"""
DOL file format constants and structures
"""

from dataclasses import dataclass
from struct import Struct
from typing import BinaryIO, ClassVar, Self


@dataclass(frozen=True)
class DolHeader:
    """Container for the rel header struct"""

    STRUCT: ClassVar[Struct] = Struct(">18I18I18IIII")

    section_offsets: list[int]
    section_addresses: list[int]
    section_lengths: list[int]
    bss_address: int
    bss_length: int
    entry_point: int

    def to_binary(self) -> bytes:
        """Gets the binary representaiton of the header"""

        return self.STRUCT.pack(
            *self.section_offsets,
            *self.section_addresses,
            *self.section_lengths,
            self.bss_address,
            self.bss_length,
            self.entry_point,
        )

    @classmethod
    def from_binary(cls, data: BinaryIO) -> Self:
        ret = cls.STRUCT.unpack(data.read(cls.STRUCT.size))

        return cls(
            list(ret[18 * 0 : 18 * 1]),
            list(ret[18 * 1 : 18 * 2]),
            list(ret[18 * 2 : 18 * 3]),
            *ret[18 * 3 :],
        )

    @classmethod
    def binary_size(cls) -> int:
        """Calculates the binary size of the struct"""

        return cls.STRUCT.size
