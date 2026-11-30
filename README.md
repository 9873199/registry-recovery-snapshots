# dissect.regf

A Dissect module implementing a parser for Windows registry file format, used to store application and OS configuration
on Windows operating systems. For more information, please see [the
documentation](https://docs.dissect.tools/en/latest/projects/dissect.regf/index.html).

## Requirements

This project is part of the Dissect framework and requires Python.

Information on the supported Python versions can be found in the Getting Started section of [the documentation](https://docs.dissect.tools/en/latest/index.html#getting-started).

## Installation

`dissect.regf` is available on [PyPI](https://pypi.org/project/dissect.regf/).

```bash
pip install dissect.regf
```

This module is also automatically installed if you install the `dissect` package.

## Read-only hive recovery

Modern Windows registry transaction logs (`HvLE`, used by `.LOG1` and `.LOG2`) can be validated and replayed into an
independent in-memory view:

```python
from dissect.regf import RecoveryStatus, recover_hive

with open("NTUSER.DAT", "rb") as hive, open("NTUSER.DAT.LOG1", "rb") as log1, open("NTUSER.DAT.LOG2", "rb") as log2:
    result = recover_hive(hive, log1, log2, log_names=["NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2"])

if result.status is RecoveryStatus.RECOVERED:
    report = result.report
    print(report.last_sequence, report.safe_hive_bins_data_size)
    print(result.hive.open("Software"))
```

`recover_hive_files("NTUSER.DAT", "NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2")` is the path-based equivalent and opens every
evidence file with `rb`.

Recovery never writes to the supplied streams and never closes them. A view is only published after the complete selected
HvLE chain passes pairing, sequence, hash and dirty-page range checks. Legacy `DIRT` logs report
`RecoveryStatus.UNSUPPORTED`. Structural issues found after replay are kept separate in
`result.report.structure`, together with the byte ranges that passed hive bin and cell validation.

## Build and test instructions

This project uses `tox` to build source and wheel distributions. Run the following command from the root folder to build
these:

```bash
tox -e build
```

The build artifacts can be found in the `dist/` directory.

`tox` is also used to run linting and unit tests in a self-contained environment. To run both linting and unit tests
using the default installed Python version, run:

```bash
tox
```

For a more elaborate explanation on how to build and test the project, please see [the
documentation](https://docs.dissect.tools/en/latest/contributing/tooling.html).

## Contributing

The Dissect project encourages any contribution to the codebase. To make your contribution fit into the project, please
refer to [the development guide](https://docs.dissect.tools/en/latest/contributing/developing.html).

## Copyright and license

Dissect is released as open source by Fox-IT (<https://www.fox-it.com>) part of NCC Group Plc
(<https://www.nccgroup.com>).

Developed by the Dissect Team (<dissect@fox-it.com>) and made available at <https://github.com/fox-it/dissect>.

License terms: AGPL3 (<https://www.gnu.org/licenses/agpl-3.0.html>). For more information, see the LICENSE file.
