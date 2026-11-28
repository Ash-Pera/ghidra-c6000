#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Argument registers a function's code uses before writing them. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000ArgumentRegistersTest.java prepare declares the
eight functions, as ELF symbols would, and gives typed a hand-written prototype. Words are
TI cl6x 8.3.15 output (-mv6740 --no_compress), listed by dis6x (SPRUFE8B 3.5, 4.2):

  1000 slot     B B3 ; ADD A4,B4,A4 ; NOP 4: A4 and B4 read only in the return's delay slots
  1040 fwd      B slot ; NOP 5: a tail call, its arguments are slot's
  1080 same     MVK 1,A4 || ADD 1,A4,A5 ; B B3 ; ADD A5,A4,A4 ; NOP 4: the ADD in MVK's
                packet reads the caller's A4
  10c0 late     LDW *B15,A6 ; NOP 3 ; ADD 1,A6,A4 ; B B3 ; NOP 5: the ADD issues in the
                load's last delay slot and reads the caller's A6
  1100 saver    STW A10,*B15--[2] ; MV A4,A10 ; ADD 1,A10,A4 ; LDW *++B15[2],A10 ; B B3 ;
                NOP 5: A10 is saved and restored, not an argument
  1140 pairarg  B B3 ; ADD A4,A5,A4 ; NOP 4: A5:A4, one 8-byte argument
  1180 typed    as slot, with a hand-written void typed(void)
  11c0 opaque   B B5 ; ADD 1,A4,A4 ; NOP 4: a branch through an unknown register
"""

from pathlib import Path
import struct
import sys

WORDS = {
    0x1000: 0x000C0362, 0x1004: 0x02109078, 0x1008: 0x00006000, 0x1040: 0x0FFFF810,
    0x1044: 0x00008000, 0x1080: 0x020000A9, 0x1084: 0x02902058, 0x1088: 0x000C0362,
    0x108C: 0x0210A078, 0x1090: 0x00006000, 0x10C0: 0x033C02E4, 0x10C4: 0x00004000,
    0x10C8: 0x02182058, 0x10CC: 0x000C0362, 0x10D0: 0x00008000, 0x1100: 0x053C54F4,
    0x1104: 0x05100FD8, 0x1108: 0x02282058, 0x110C: 0x053C52E4, 0x1110: 0x000C0362,
    0x1114: 0x00008000, 0x1140: 0x000C0362, 0x1144: 0x02148078, 0x1148: 0x00006000,
    0x1180: 0x000C0362, 0x1184: 0x02109078, 0x1188: 0x00006000, 0x11C0: 0x00140362,
    0x11C4: 0x02102058, 0x11C8: 0x00006000,
}


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x200)
    for address, word in WORDS.items():
        struct.pack_into(endian + "I", image, address - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
