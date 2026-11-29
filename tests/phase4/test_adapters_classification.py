"""Phase 4 adapter identity tests.

These compile tiny ELF fixtures that expose exactly the symbol sets the
adapters look for. The real loader's ``--classify`` path is then asked to
identify them, so the test exercises the same inspection code the agent uses
at discovery time. No fixture implies a fixed offset or a guessed symbol.
"""

import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
LOADER = ROOT / "core-agent" / "loader"


def build_loader():
    if LOADER.exists():
        return
    subprocess.run(
        ["make", "-C", str(ROOT / "core-agent"), "loader"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def classify(path):
    result = subprocess.run(
        [str(LOADER), "--classify", str(path)],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return result.stdout.split()


class AdapterIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build_loader()
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="qfense-phase4-elf-"))
        cls.fixtures = {}

        fixtures = {
            "openssl": """
                void EVP_PKEY_CTX_new_from_name(void) {}
                void EVP_PKEY_generate(void) {}
            """,
            "boringssl": """
                void CBS_get_asn1(void) {}
                void EVP_PKEY_CTX_new_id(void) {}
                void EVP_PKEY_keygen(void) {}
            """,
            "openssl11": """
                void EVP_PKEY_CTX_new_id(void) {}
                void EVP_PKEY_keygen(void) {}
            """,
            "gnutls": """
                void gnutls_privkey_generate2(void) {}
            """,
            "hybrid": """
                void CBS_get_asn1(void) {}
                void EVP_PKEY_CTX_new_id(void) {}
                void EVP_PKEY_keygen(void) {}
                void EVP_PKEY_CTX_new_from_name(void) {}
                void EVP_PKEY_generate(void) {}
            """,
            "plain": """
                void not_crypto(void) {}
            """,
        }
        for name, source in fixtures.items():
            src = cls.tmp / f"{name}.c"
            out = cls.tmp / f"lib{name}.so"
            src.write_text(source)
            subprocess.run(
                ["gcc", "-shared", "-fPIC", "-o", str(out), str(src)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            cls.fixtures[name] = out

        # A Go-style symbol name contains '/'. Use the assembler directly so
        # the fixture does not depend on a Go toolchain.
        go_src = cls.tmp / "go_fixture.c"
        go_src.write_text(
            '__asm__(".text\\n"\n'
            '        ".globl \\"crypto/ecdsa.GenerateKey\\"\\n"\n'
            '        ".type \\"crypto/ecdsa.GenerateKey\\", @function\\n"\n'
            '        "\\"crypto/ecdsa.GenerateKey\\":\\n"\n'
            '        "  ret\\n"\n'
            '        ".size \\"crypto/ecdsa.GenerateKey\\", '
            '.-\\"crypto/ecdsa.GenerateKey\\"\\n");\n'
            "int main(void) { return 0; }\n"
        )
        go_bin = cls.tmp / "go_fixture"
        subprocess.run(
            ["gcc", "-o", str(go_bin), str(go_src)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        cls.fixtures["go"] = go_bin

        strip = shutil.which("strip")
        if strip:
            stripped = cls.tmp / "go_fixture_stripped"
            shutil.copy2(go_bin, stripped)
            subprocess.run(
                [strip, "--strip-all", str(stripped)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            cls.fixtures["go_stripped"] = stripped

    def test_each_adapter_identifies_its_own_symbol_set(self):
        self.assertEqual(classify(self.fixtures["openssl"]), ["openssl"])
        self.assertEqual(classify(self.fixtures["boringssl"]), ["boringssl"])
        self.assertEqual(classify(self.fixtures["gnutls"]), ["gnutls"])
        self.assertEqual(classify(self.fixtures["go"]), ["go"])

    def test_openssl_1_1_1_is_unsupported_not_misclassified_as_boringssl(self):
        # It has new_id/keygen but not CBS_get_asn1 or new_from_name.
        self.assertEqual(classify(self.fixtures["openssl11"]), ["unsupported"])

    def test_provider_constructor_wins_over_boringssl_markers(self):
        # A hypothetical object with both marker sets must not be attached
        # twice: the BoringSSL identity requires the provider constructor to
        # be absent.
        self.assertEqual(classify(self.fixtures["hybrid"]), ["openssl"])

    def test_unrelated_elf_is_not_claimed(self):
        self.assertEqual(classify(self.fixtures["plain"]), ["unsupported"])
        self.assertEqual(classify("/bin/sh"), ["unsupported"])

    def test_stripped_go_binary_is_reported_unsupported(self):
        if "go_stripped" not in self.fixtures:
            self.skipTest("strip is unavailable")
        self.assertEqual(classify(self.fixtures["go"]), ["go"])
        self.assertEqual(classify(self.fixtures["go_stripped"]), ["unsupported"])

    def test_adapter_list_is_stable(self):
        result = subprocess.run(
            [str(LOADER), "--list-adapters"],
            check=True,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(
            result.stdout.split(), ["openssl", "boringssl", "gnutls", "go"]
        )


if __name__ == "__main__":
    unittest.main()
