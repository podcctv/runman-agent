"""Exercise the installer's TOML editor against isolated instance inventories."""
import ipaddress
import json
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import tomllib
import unittest
from uuid import uuid4


INSTALLER = Path(__file__).resolve().parents[1] / "install-rust-v2.sh"
SOURCE = INSTALLER.read_text(encoding="utf-8")
FUNCTION = SOURCE.split("configure_existing_ipv6_network() {", 1)[1]
EDITOR = FUNCTION.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
VALIDATOR = SOURCE.split("/proc/net/if_inet6 <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
MIGRATION = SOURCE.split("migration_network_preflight() {", 1)[1].split("\n}", 1)[0]
PREFIX = "2001:db8:1::/64"
POOL = ["2001:db8:1::99", "2001:db8:1::8", "2001:db8:1::42"]
CONFIG = """\
[network]
ipv6_mode = "subnet"
ipv6_prefix = "2001:db8:1::/64"
ipv6_ndp_uplink = "ens3"
ipv6_pool = [ # a closing ] in a comment
    "2001:db8:1::99",
    "2001:db8:1::8",
    "2001:db8:1::42", # keep slot order
]
bridge = "rmbr0"
"""


class PoolPreflight(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.inventory = self.root / "if_inet6"
        # Primary plus a deprecated alias on a second host interface.
        self.inventory.write_text("".join(
            f"{int(ipaddress.IPv6Address(ip)):032x} 02 40 00 {flags} {dev}\n"
            for ip, flags, dev in [(POOL[0], "80", "eth0"), (POOL[1], "a0", "eth1")]
        ), encoding="ascii")

    def validate(self, pool, prefix=PREFIX):
        return subprocess.run(
            [sys.executable, "-", prefix, pool, str(self.inventory)], input=VALIDATOR,
            text=True, capture_output=True, cwd=self.root,
        )

    def test_host_addresses_are_never_claimed(self):
        for alias in [POOL[0], "2001:0db8:1:0:0:0:0:8"]:
            result = self.validate(f"{POOL[2]},{alias}")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("overlaps host", result.stderr)
            self.assertFalse(result.stdout)
        self.inventory.unlink()
        self.assertNotEqual(self.validate(POOL[2]).returncode, 0)

    def test_explicit_pool_order_and_bad_inputs(self):
        pool = f"{POOL[2]},2001:db8:1::c"
        self.assertEqual(self.validate(pool).stdout.strip(), pool)
        for bad in [f"{POOL[2]}%eth0", f"{pool},{POOL[2]}", "2001:db8:2::1"]:
            self.assertNotEqual(self.validate(bad).returncode, 0)
        self.assertNotEqual(self.validate(POOL[2], "2001:db8:1::/97").returncode, 0)

    @unittest.skipUnless(shutil.which("bash") and shutil.which("python3"), "requires Bash and Python 3")
    def test_migration_checks_effective_mode_and_capacity(self):
        (self.root / "config.toml").write_text('ipv6_mode = "none"\n', encoding="ascii")
        (self.root / "manifest.json").write_text('{"instances": [{}, {}]}', encoding="ascii")
        script = """
set -eu
die() { echo "$*" >&2; exit 1; }
MIGRATION_DIR=.
IPV6=$1
IPV6_POOL=$2
migration_network_preflight() {
""" + MIGRATION + """
}
migration_network_preflight
echo "$migration_ipv6_mode"
"""
        for requested, pool, expected in [
            ("auto", "", "none"), ("snat", "", "snat"),
            ("subnet", ",".join(POOL), "subnet"), ("subnet", POOL[0], None),
        ]:
            result = subprocess.run(
                ["bash", "-c", script, "test", requested, pool],
                cwd=self.root, capture_output=True, text=True,
            )
            if expected is None:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("at least 2 addresses", result.stderr)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)


class PoolUpgrade(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / "config.toml"
        self.output = self.root / "new.toml"
        self.data = self.root / "custom"
        self.config.write_text(f"data_dir = {json.dumps(str(self.data))}\n" + CONFIG, encoding="utf-8")

    def record(self, idx, **fields):
        name = str(uuid4())
        path = self.data / "instances" / name / "instance.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(dict(id=name, idx=idx, **fields)), encoding="utf-8")
        return path

    def edit(self, mode="subnet", prefix=PREFIX, uplink="", pool="", error=None):
        original = self.config.read_bytes()
        result = subprocess.run(
            [sys.executable, "-", str(self.config), str(self.output), mode, prefix,
             uplink, pool, str(self.root / "unused-default")],
            input=EDITOR, text=True, capture_output=True, cwd=self.root,
        )
        self.assertEqual(original, self.config.read_bytes())
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            self.assertFalse(self.output.exists())
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return tomllib.loads(self.output.read_text(encoding="utf-8"))["network"]

    def test_omitted_flags_preserve_pool_uplink_comments_and_order(self):
        self.record(2, desired="stopped")
        self.record(99, builder=True)
        network = self.edit()
        self.assertEqual(network["ipv6_pool"], POOL)
        self.assertEqual(network["ipv6_ndp_uplink"], "ens3")
        self.assertEqual(self.output.read_bytes(), self.config.read_bytes())

    def test_incompatible_prefix_requires_explicit_replacement(self):
        self.edit(prefix="2001:db8:2::/64", error="compatible --ipv6-pool")
        network = self.edit(prefix="2001:db8:2::/64", pool="2001:db8:2::a", uplink="eth1")
        self.assertEqual(network["ipv6_pool"], ["2001:db8:2::a"])
        self.assertEqual(network["ipv6_ndp_uplink"], "eth1")
        self.assertEqual(network["bridge"], "rmbr0")

    def test_pool_and_uplink_can_be_changed_independently(self):
        network = self.edit(pool=",".join(reversed(POOL)))
        self.assertEqual(network["ipv6_pool"], POOL[::-1])
        self.assertEqual(network["ipv6_ndp_uplink"], "ens3")
        network = self.edit(uplink="eth1")
        self.assertEqual(network["ipv6_pool"], POOL)
        self.assertEqual(network["ipv6_ndp_uplink"], "eth1")

    def test_short_pool_rejected_by_highest_slot_including_stopped(self):
        self.record(0)
        self.record(2, desired="stopped")
        self.edit(pool=",".join(POOL[:2]), error="at least 3 addresses")
        self.record(10)
        self.edit(error="at least 11 addresses")

    def test_unknown_or_duplicate_slots_block_rewrite(self):
        self.record(1)
        path = self.record(1)
        self.edit(error="duplicate instance slot")
        path.write_text('{"idx":', encoding="utf-8")
        self.edit(error="cannot read IPv6 slot")
        path.unlink()
        self.edit(error="cannot verify IPv6 slot")

    def test_invalid_existing_pool_does_not_fall_back_to_whole_prefix(self):
        old = self.config.read_text(encoding="utf-8")
        self.config.write_text(old.replace(POOL[0], POOL[1]), encoding="utf-8")
        self.edit(error="duplicate IPv6 addresses")

    def test_explicit_non_subnet_modes_clear_multiline_pool(self):
        for mode in ("snat", "none"):
            with self.subTest(mode=mode):
                network = self.edit(mode=mode, prefix="")
                self.assertEqual(network["ipv6_mode"], mode)
                self.assertEqual(network["ipv6_pool"], [])
                self.assertEqual(network["bridge"], "rmbr0")

    def test_first_subnet_update_without_pool_still_allows_routed_prefix(self):
        self.config.write_text('[network]\nipv6_mode = "none"\n', encoding="utf-8")
        network = self.edit()
        self.assertEqual(network["ipv6_mode"], "subnet")
        self.assertEqual(network["ipv6_ndp_uplink"], "")
        self.assertFalse(network.get("ipv6_pool"))


if __name__ == "__main__":
    unittest.main()
