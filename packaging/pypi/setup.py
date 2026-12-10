"""Platform wheel for the Go binary.

The version comes from ATTACKSCOUT_VERSION and the wheel platform tag from
ATTACKSCOUT_PLAT (for example manylinux_2_17_x86_64.manylinux2014_x86_64).
Use scripts/build_wheels.py: it puts the binary in src/attackscout/bin first.
"""
import os

from setuptools import setup
from setuptools.dist import Distribution

try:
    from wheel.bdist_wheel import bdist_wheel
except ImportError:  # pragma: no cover
    from setuptools.command.bdist_wheel import bdist_wheel


class PlatformWheel(bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False  # the wheel carries a native binary

    def get_tag(self):
        plat = os.environ.get("ATTACKSCOUT_PLAT")
        if not plat:
            raise SystemExit("ATTACKSCOUT_PLAT is not set: build with scripts/build_wheels.py")
        return "py3", "none", plat


class BinaryDistribution(Distribution):
    def has_ext_modules(self):
        return True


version = os.environ.get("ATTACKSCOUT_VERSION")
if not version:
    raise SystemExit("ATTACKSCOUT_VERSION is not set: build with scripts/build_wheels.py")

setup(version=version, cmdclass={"bdist_wheel": PlatformWheel}, distclass=BinaryDistribution)
