"""FIT CRC-16 with the 16-entry nibble table from the FIT protocol page."""

TABLE = (
    0x0000, 0xCC01, 0xD801, 0x1400, 0xF001, 0x3C00, 0x2800, 0xE401,
    0xA001, 0x6C00, 0x7800, 0xB401, 0x5000, 0x9C01, 0x8801, 0x4400,
)


def crc16(data: bytes, crc: int = 0) -> int:
    """Return the FIT CRC of data, starting from crc."""
    for byte in data:
        tmp = TABLE[crc & 0xF]
        crc = (crc >> 4) & 0x0FFF
        crc = crc ^ tmp ^ TABLE[byte & 0xF]
        tmp = TABLE[crc & 0xF]
        crc = (crc >> 4) & 0x0FFF
        crc = crc ^ tmp ^ TABLE[(byte >> 4) & 0xF]
    return crc
