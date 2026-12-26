"""One printer, two protocols: PJL on 9100 (Dionaea) and IPP on 631 (ipp-printer)
must name the same model, serial number and firmware."""

import re
import unittest
from pathlib import Path

ADDONS = Path(__file__).resolve().parents[2] / "addons"
PJL = ("dionaea/configs/printer.yaml", "dionaea/images/dionaea/services/printer.yaml")
IPP = "ipp-printer/images/ipp-printer/printer.go"


class PrinterIdentity(unittest.TestCase):
    def test_ipp_and_pjl_agree(self):
        go = (ADDONS / IPP).read_text(encoding="utf-8")
        ipp = {
            k: re.search(rf'printer{k}\s*=\s*"([^"]+)"', go)[1]
            for k in ("Model", "Serial", "Firmware")
        }
        for name in PJL:
            with self.subTest(name):
                text = (ADDONS / name).read_text(encoding="utf-8")
                found = re.search(
                    r'info_id: "([^;]+);MODEL:([^;]+);SERIAL:([^;]+);FW:([^"]+)"', text
                )
                self.assertIsNotNone(found, "no info_id")
                line, model, serial, firmware = found.groups()
                self.assertEqual(line.lower(), ipp["Model"].lower())
                self.assertTrue(ipp["Model"].endswith(model))
                self.assertEqual((serial, firmware), (ipp["Serial"], ipp["Firmware"]))


if __name__ == "__main__":
    unittest.main()
