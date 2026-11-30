from __future__ import annotations

import json
from pathlib import Path

from tests.recovery_fixtures import standard_fixture


def main() -> None:
    output = Path(__file__).parent / "minimal"
    fixture = standard_fixture()
    fixture.write(output)
    (output / "manifest.json").write_text(json.dumps(fixture.manifest(), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
