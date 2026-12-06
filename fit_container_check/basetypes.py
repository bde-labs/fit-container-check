"""FIT base types (Table 7 of the FIT protocol page), restated."""

from typing import Dict, NamedTuple


class BaseType(NamedTuple):
    name: str
    size: int
    invalid: int


BASE_TYPES: Dict[int, BaseType] = {
    0: BaseType("enum", 1, 0xFF),
    1: BaseType("sint8", 1, 0x7F),
    2: BaseType("uint8", 1, 0xFF),
    3: BaseType("sint16", 2, 0x7FFF),
    4: BaseType("uint16", 2, 0xFFFF),
    5: BaseType("sint32", 4, 0x7FFFFFFF),
    6: BaseType("uint32", 4, 0xFFFFFFFF),
    7: BaseType("string", 1, 0x00),
    8: BaseType("float32", 4, 0xFFFFFFFF),
    9: BaseType("float64", 8, 0xFFFFFFFFFFFFFFFF),
    10: BaseType("uint8z", 1, 0x00),
    11: BaseType("uint16z", 2, 0x0000),
    12: BaseType("uint32z", 4, 0x00000000),
    13: BaseType("byte", 1, 0xFF),
    14: BaseType("sint64", 8, 0x7FFFFFFFFFFFFFFF),
    15: BaseType("uint64", 8, 0xFFFFFFFFFFFFFFFF),
    16: BaseType("uint64z", 8, 0x0000000000000000),
}


def endian_bit(type_number: int) -> int:
    """Return the endian-ability bit Table 7 gives this type (1 for sizes above 1)."""
    return 1 if BASE_TYPES[type_number].size > 1 else 0
