import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_module():
    path = ROOT / "scripts" / "make_version_info.py"
    spec = importlib.util.spec_from_file_location("make_version_info", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VersionInfoTests(unittest.TestCase):
    def setUp(self):
        self.module = load_module()

    def test_three_part_version_is_padded(self):
        self.assertEqual(self.module.version_numbers("0.1.0"), [0, 1, 0, 0])

    def test_short_version_is_padded(self):
        self.assertEqual(self.module.version_numbers("2"), [2, 0, 0, 0])

    def test_long_version_is_trimmed(self):
        self.assertEqual(self.module.version_numbers("1.2.3.4.5"), [1, 2, 3, 4])

    def test_numbers_are_fixed(self):
        text = self.module.build_text("1.2.3")
        self.assertIn("filevers=(1, 2, 3, 0)", text)
        self.assertIn("prodvers=(1, 2, 3, 0)", text)
        self.assertIn("'FileVersion', '1.2.3.0'", text)

    def test_metadata_is_present(self):
        text = self.module.build_text("0.1.0")
        self.assertIn("'ProductName', 'ZLUKAnet Checker'", text)
        self.assertIn("'OriginalFilename', 'netcheck.exe'", text)
        self.assertIn("'CompanyName', 'ZLUKA'", text)

    def test_text_is_valid_expression(self):
        compile(self.module.build_text("0.1.0"), "version_info.txt", "eval")

    def test_version_is_read_from_package(self):
        self.assertRegex(self.module.read_version(), r"^\d+\.\d+")


if __name__ == "__main__":
    unittest.main()
