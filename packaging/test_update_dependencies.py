import importlib.util
import pathlib
import unittest
import types
import tempfile
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("update_dependencies", pathlib.Path(__file__).with_name("update-dependencies.py"))
deps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deps)


class UpdateDependenciesTests(unittest.TestCase):
    def test_inventory_and_missing_only(self):
        inventory = deps.installed_packages("nginx\t1.22.1-9\tinstall ok installed\nlibxml2:amd64\t2.9.14\tinstall ok installed\nold\t1\tdeinstall ok config-files\n")
        self.assertEqual(deps.missing_dependencies(["nginx", "libxml2", "libyajl-dev"], inventory, "amd64"), ["libyajl-dev"])
        self.assertEqual(deps.missing_dependencies(["libxml2"], inventory, "arm64"), ["libxml2"])

    def test_existing_direct_and_transitive_replacement_rejected(self):
        for plan in ["Inst nginx [1.22.1] (1.24 Debian)", "Inst libxml2:amd64 [2.9.14] (2.10 Debian)", "Remv nginx [1.22.1]", "Inst unknown [1] (2 Debian)"]:
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                deps.validate_plan(plan, {"nginx": "1.22.1", "libxml2:amd64": "2.9.14"})
        deps.validate_plan("Inst libyajl2 (2.1.0 Debian [amd64])\nConf libyajl2 (2.1.0 Debian)", {"nginx": "1.22.1"})

    def test_pins_all_existing_exact_versions(self):
        self.assertEqual(deps.pin_inventory({"nginx": "1.22.1-9", "libxml2:amd64": "2.9.14"}), "Package: libxml2:amd64\nPin: version 2.9.14\nPin-Priority: 1001\n\nPackage: nginx\nPin: version 1.22.1-9\nPin-Priority: 1001\n\n")

    def test_invalid_inventory_and_platform(self):
        for output in ["bad", "nginx\t1\tinstall ok installed\nnginx\t2\tinstall ok installed", "evil*\t1\tinstall ok installed", "nginx\t1\nPin: evil\tinstall ok installed"]:
            with self.subTest(output=output), self.assertRaises(ValueError):
                deps.installed_packages(output)
        with self.assertRaises(ValueError):
            deps.dependencies("debian-14")

    def test_platform_packages(self):
        self.assertIn("libaio1", deps.dependencies("debian-12"))
        self.assertIn("libaio1t64", deps.dependencies("debian-13"))
        self.assertIn("libjpeg-turbo8-dev", deps.dependencies("ubuntu-24.04"))
        for platform in ("debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"):
            self.assertIn("libyajl2", deps.dependencies(platform))
        # Recovery of a prebuilt engine needs YAJL without compiler packages.
        root = pathlib.Path(__file__).parent
        self.assertIn('module(source/"update-dependencies.py", "fresh_dependencies").dependencies(r["platform"])',
                      (root / "fresh-install.py").read_text())
        self.assertIn("libtinfo6 libyajl2", (root / "install.sh").read_text())

    def test_freetype_uses_the_platform_package_identity(self):
        for platform, expected in {
            "debian-12": "libfreetype6-dev", "ubuntu-22.04": "libfreetype6-dev",
            "debian-13": "libfreetype-dev", "ubuntu-24.04": "libfreetype-dev",
            "ubuntu-26.04": "libfreetype-dev",
        }.items():
            with self.subTest(platform=platform):
                self.assertEqual([name for name in deps.dependencies(platform) if name.startswith("libfreetype")], [expected])

    def test_present_packages_never_invoke_apt(self):
        with patch.object(deps.os, "geteuid", return_value=0), patch.object(deps, "inventory", return_value={"nginx": "old"}), patch.object(deps, "dependencies", return_value=["nginx"]), patch.object(deps.subprocess, "check_output", return_value="amd64\n"), patch.object(deps.subprocess, "run") as run:
            deps.install("debian-12")
            run.assert_not_called()

    def test_replacement_plan_stops_before_real_install(self):
        real = tempfile.TemporaryDirectory
        with patch.object(deps.os, "geteuid", return_value=0), patch.object(deps, "inventory", return_value={"nginx": "1"}), patch.object(deps, "dependencies", return_value=["nginx", "missing"]), patch.object(deps.subprocess, "check_output", return_value="amd64\n"), patch.object(deps.tempfile, "TemporaryDirectory") as directory, patch.object(deps.subprocess, "run", side_effect=[types.SimpleNamespace(returncode=0), types.SimpleNamespace(stdout="Inst nginx [1] (2 Debian)")]) as run:
            # Host unit tests use a writable temporary parent; runtime uses /var/lib.
            directory.side_effect = lambda **kwargs: real(prefix=kwargs["prefix"])
            with self.assertRaisesRegex(ValueError, "replace"):
                deps.install("debian-12")
            self.assertEqual(run.call_count, 2)
            self.assertIn("--no-upgrade", run.call_args.args[0])
            self.assertIn("--no-remove", run.call_args.args[0])

    def test_update_installer_and_packager_include_guarded_helper(self):
        root = pathlib.Path(__file__).parent
        installer = (root / "install.sh").read_text()
        self.assertIn('python3 "$HERE/update-dependencies.py" "$PANEL_PLATFORM" "${DEPENDENCY_ARGS[@]}"', installer)
        self.assertIn('THIRD_PARTY_NOTICES.txt update-dependencies.py; do', installer)
        packager = (root / "build-release.sh").read_text()
        self.assertIn('"$BUILD_ROOT/packaging/update-dependencies.py"', packager)
        self.assertIn("waf-build-directories.py update-dependencies.py ", packager)
        self.assertIn("-p test_update_dependencies.py", packager)

    def test_panel_only_missing_dependency_refuses_without_apt_or_simulation(self):
        with patch.object(deps.os,"geteuid",return_value=0),patch.object(deps,"inventory",return_value={"nginx":"old"}),patch.object(deps,"dependencies",return_value=["nginx","missing"]),patch.object(deps.subprocess,"check_output",return_value="amd64\n"),patch.object(deps.subprocess,"run")as run:
            with self.assertRaisesRegex(ValueError,"refuses package installation"):
                deps.install("debian-12",check_only=True)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
