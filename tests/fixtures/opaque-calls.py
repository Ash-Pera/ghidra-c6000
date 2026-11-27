#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build exact-schedule calls out of a function. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000OpaqueCallsTest.java prepare declares
the fifteen functions, as ELF symbols would. Words are TI cl6x 8.3.15 output
(-mv6740 --no_compress), listed by dis6x (SPRUFE8B 4.2.6, B, MVK/MVKH, ADDKPC):

  1000 leaf     B B3 ; ADD A4,A4,A4 ; NOP 4: returns 2x
  1040 dcall    MV B3,B13 ; MVK 5,A4 ; B leaf ; MVKL ret1,B3 ; MVKH ret1,B3 ; NOP 3 ;
                ret1: ADD 1,A4,A4 ; B B13 ; NOP 5: a direct call, leaf(5) + 1
  1080 rcall    MV B3,B13 ; MVK 9,A4 ; B B4 ; ADDKPC ret2,B3,4 ; ret2: ADD 1,A4,A4 ;
                B B13 ; NOP 5: a call through the pointer in B4, f(9) + 1
  10c0 copylink MV B3,B13 ; MVKL ret4,A3 ; MVKH ret4,A3 ; MVK 3,A4 ; B leaf ;
                MV A3,B3 ; NOP 4 ; ret4: ADD 1,A4,A4 ; B B13 ; NOP 5: the link is a copy
  1100 predlink MV A4,A1 || MV B3,B13 ; [!A1] B leaf || [!A1] MVKL ret5,B3 ;
                [!A1] MVKH ret5,B3 || [!A1] MVK 7,A4 ; NOP 4 ; ret5: ADD 2,A4,A4 ;
                B B13 ; NOP 5: the link is written under the call's own predicate
  1140 loadcall MV B3,B13 ; B leaf ; MVKL ret6,B3 ; MVKH ret6,B3 ; NOP ; LDW *A4,A4 ;
                NOP ; ret6: B B13 ; NOP 5: the load lands in the callee's cycles
  1180 nolink   MV A4,A1 || MV B3,B13 ; B leaf ; [A1] MVKL ret7,B3 ; [A1] MVKH ret7,B3 ;
                NOP 3 ; ret7: B B13 ; NOP 5: the link is written under a predicate the
                path does not know, so B3 is no exact link
  11c0 tcall    MVK 4,A4 ; B leaf ; NOP 5: B3 still holds the entry link, a tail call
  1200 rtwo     MV B3,B13 ; MVKL leaf,B4 ; MVKH leaf,B4 ; MVK 9,A4 ; B B4 ;
                ADDKPC r21,B3,4 ; r21: MVKL dcall,B5 ; MVKH dcall,B5 ; B B5 ;
                ADDKPC r22,B3,4 ; r22: B B13 ; NOP 5: two calls through known pointers
  1240 rdyn     MV B3,B13 ; MV B4,B10 ; B B4 ; ADDKPC r31,B3,4 ; r31: B B10 ;
                ADDKPC r32,B3,4 ; r32: B B13 ; NOP 5: two calls through an unknown pointer
  1280 twoarg   MV B3,B13 ; MVK 5,A4 ; B leaf ; MVKL r41,B3 ; MVKH r41,B3 ; NOP 3 ;
                r41: B pair ; MVKL r42,B3 ; MVKH r42,B3 ; MVK 7,B4 ; NOP 2 ; r42: B B13 ;
                NOP 5: the second call's B4 is written after the first call returns
  12c0 pair     B B3 ; ADD A4,B4,A4 ; NOP 4: two arguments, no declared prototype
  1300 ldarg    as twoarg, but B4 is loaded: r51: B pair || LDW *B15,B4 ; MVKL r52,B3 ;
                MVKH r52,B3 ; NOP 3 ; r52: B B13 ; NOP 5
  1340 mparg    as twoarg, but B4 is an MPY result landing at E2: r61: B pair ;
                MVKL r62,B3 ; MVKH r62,B3 ; MVK 7,B5 ; MPY B5,B5,B4 ; NOP 1 ; r62: B B13 ; NOP 5
  1380 predarg  as twoarg, but B4 is written under a predicate the path knows: r71: B pair ||
                MVK 1,B0 ; MVKL r72,B3 ; MVKH r72,B3 ; [B0] MVK 7,B4 ; NOP 2 ; r72: B B13 ; NOP 5
"""

from pathlib import Path
import struct
import sys

WORDS = {
    0x1000: 0x000C0362, 0x1004: 0x02108078, 0x1008: 0x00006000, 0x1040: 0x068C06A2,
    0x1044: 0x020002A8, 0x1048: 0x0FFFF810, 0x104C: 0x01882C2A, 0x1050: 0x0180006A,
    0x1054: 0x00004000, 0x1058: 0x02102058, 0x105C: 0x00340362, 0x1060: 0x00008000,
    0x1080: 0x068C06A2, 0x1084: 0x020004A8, 0x1088: 0x00100362, 0x108C: 0x01848162,
    0x1090: 0x02102058, 0x1094: 0x00340362, 0x1098: 0x00008000, 0x10C0: 0x068C06A2,
    0x10C4: 0x01886E28, 0x10C8: 0x01800068, 0x10CC: 0x020001A8, 0x10D0: 0x0FFFE810,
    0x10D4: 0x018C16A2, 0x10D8: 0x00006000, 0x10DC: 0x02102058, 0x10E0: 0x00340362,
    0x10E4: 0x00008000, 0x1100: 0x00900FD9, 0x1104: 0x068C06A2, 0x1108: 0x9FFFE011,
    0x110C: 0x91888E2A, 0x1110: 0x9180006B, 0x1114: 0x920003A8, 0x1118: 0x00006000,
    0x111C: 0x02104058, 0x1120: 0x00340362, 0x1124: 0x00008000, 0x1140: 0x068C06A2,
    0x1144: 0x0FFFD810, 0x1148: 0x0188AE2A, 0x114C: 0x0180006A, 0x1154: 0x02100264,
    0x115C: 0x00340362, 0x1160: 0x00008000, 0x1180: 0x00900FD9, 0x1184: 0x068C06A2,
    0x1188: 0x0FFFD010, 0x118C: 0x8188CC2A, 0x1190: 0x8180006A, 0x1194: 0x00004000,
    0x1198: 0x00340362, 0x119C: 0x00008000, 0x11C0: 0x02000228, 0x11C4: 0x0FFFC810,
    0x11C8: 0x00008000, 0x1200: 0x068C06A2, 0x1204: 0x0208002A, 0x1208: 0x0200006A,
    0x120C: 0x020004A8, 0x1210: 0x00100362, 0x1214: 0x01868162, 0x1218: 0x0288202A,
    0x121C: 0x0280006A, 0x1220: 0x00140362, 0x1224: 0x01828162, 0x1228: 0x00340362,
    0x122C: 0x00008000, 0x1240: 0x068C06A2, 0x1244: 0x051006A2, 0x1248: 0x00100362,
    0x124C: 0x01848162, 0x1250: 0x00280362, 0x1254: 0x01868162, 0x1258: 0x00340362,
    0x125C: 0x00008000, 0x1280: 0x068C06A2, 0x1284: 0x020002A8, 0x1288: 0x0FFFB010,
    0x128C: 0x01894C2A, 0x1290: 0x0180006A, 0x1294: 0x00004000, 0x1298: 0x00000810,
    0x129C: 0x0189562A, 0x12A0: 0x0180006A, 0x12A4: 0x020003AA, 0x12A8: 0x00002000,
    0x12AC: 0x00340362, 0x12B0: 0x00008000, 0x12C0: 0x000C0362, 0x12C4: 0x02109078,
    0x12C8: 0x00006000,
    0x1300: 0x068C06A2, 0x1304: 0x020002A8, 0x1308: 0x0FFFA010, 0x130C: 0x01898C2A,
    0x1310: 0x0180006A, 0x1314: 0x00004000, 0x1318: 0x0FFFF811, 0x131C: 0x023C02E6,
    0x1320: 0x0189962A, 0x1324: 0x0180006A, 0x1328: 0x00004000, 0x132C: 0x00340362,
    0x1330: 0x00008000, 0x1340: 0x068C06A2, 0x1344: 0x020002A8, 0x1348: 0x0FFF9810,
    0x134C: 0x0189AC2A, 0x1350: 0x0180006A, 0x1354: 0x00004000, 0x1358: 0x0FFFF010,
    0x135C: 0x0189B82A, 0x1360: 0x0180006A, 0x1364: 0x028003AA, 0x1368: 0x0214AC82,
    0x1370: 0x00340362, 0x1374: 0x00008000,
    0x1380: 0x068C06A2, 0x1384: 0x020002A8, 0x1388: 0x0FFF9010, 0x138C: 0x0189CC2A,
    0x1390: 0x0180006A, 0x1394: 0x00004000, 0x1398: 0x0FFFE811, 0x139C: 0x0004A35A,
    0x13A0: 0x0189D82A, 0x13A4: 0x0180006A, 0x13A8: 0x220003AA, 0x13AC: 0x00002000,
    0x13B0: 0x00340362, 0x13B4: 0x00008000,
}


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x3c0)
    for address, word in WORDS.items():
        struct.pack_into(endian + "I", image, address - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
