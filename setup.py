from setuptools import Extension, find_packages, setup

from src.config import PYTHON_BRANCH, VERSION

# bc-shamir, vendored and compiled as one abi3 extension (decision 20).
shamir_ext = Extension(
    "src.vendor._shamir",
    sources=[
        "src/vendor/_shamirmodule.c",
        "src/vendor/bc-shamir/shamir.c",
        "src/vendor/bc-shamir/hazmat.c",
        "src/vendor/bc-shamir/interpolate.c",
        "src/vendor/bc-crypto-base/hmac.c",
        "src/vendor/bc-crypto-base/sha2.c",
        "src/vendor/bc-crypto-base/memzero.c",
    ],
    include_dirs=["src/vendor", "src/vendor/bc-shamir", "src/vendor/bc-crypto-base"],
    define_macros=[("Py_LIMITED_API", "0x030B0000")],
    py_limited_api=True,
)

major, minor = PYTHON_BRANCH
setup(
    name="fractum",
    version=VERSION,
    packages=find_packages(include=["src", "src.*"]),
    ext_modules=[shamir_ext],
    # Pinned exactly; packages/ holds these wheels and nothing else (V2-62).
    install_requires=["cryptography==50.0.2", "mnemonic==0.21"],
    entry_points={"console_scripts": ["fractum=src:cli"]},
    python_requires=f">={major}.{minor},<{major}.{minor + 1}",
)
