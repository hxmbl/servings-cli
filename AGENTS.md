# Working on servings-cli

Start in `src/main.py` for commands and `src/server.py` for service wiring. Full DHCP (`src/dhcp_server.py`) assigns addresses; ProxyDHCP (`src/proxydhcp.py`) leaves that job to the existing DHCP server. Keep their [hand-off behavior](README.md#how-it-works) distinct. Keep TFTP inside the boot directory. HTTP also checks any explicit extra roots. Both use `src/pathguard.py` for containment. Use loopback and temporary boot files for local tests, not a shared network.

## Verify

Use `uv sync --locked --python 3.12 --group dev`. For a small edit, lint the changed Python files with `uvx ruff@0.16.4 check` with the edited paths and run the nearest unit suite, for example `uv run pytest test/test_unit.py::TestParseTftpRRQ` for TFTP request parsing. For behavior changes, use `uv run pytest test/ -v -rA --tb=short` and `uvx ruff@0.16.4 check src/ scripts/ test/`. Install `tshark` for packet tests and check for skips, as [CI](.github/workflows/ci.yml) does. For CLI wiring, run `uv run servings-cli --help`, `uv run servings-cli serve --help` and `uv run servings-cli kill --help`; these check the installed entry point without binding service ports.

Be professionally curious: understand why the code is this way before changing it.
