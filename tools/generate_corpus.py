# Copyright (c) 2026 Aryamind SARL
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Cross-impl corpus generator (skeleton, PM.01 stub).

Lands in 09.06. Today's responsibility: document the contract and pin
``CONTENT_REF_SCHEMA_HASH`` from the Java side once the verifier
machinery is in place.

Workflow once 09.06 ships:

1. Build the Java reference: ``cd ../carvetrace-protocol && mvn install``.
2. Extract the SCHEMA_HASH:
   ``java -cp ... -e 'System.out.println(HexFormat.of().formatHex(
      io.carvetrace.protocol.content.ContentRefSchema.SCHEMA_HASH))'``
3. Rewrite the literal in
   ``carvetrace_verify/content/content_ref.py``.
4. Generate corpus fixtures via the Java fixture generator.
5. Drop them into ``tests/fixtures/`` and add expected-verdict YAML.

This script holds the bookkeeping and command sequencing once each step
exists. For PM.01 it intentionally raises NotImplementedError so the
human sees a clear error, not silent success on an empty corpus.
"""

from __future__ import annotations

import sys


def main() -> int:
    print(
        "PM.01 corpus generator stub: full implementation lands with "
        "prompt 09.06. Today only the Python content_ref module ships; "
        "the Java reference at io.carvetrace.protocol.content has corpus tests "
        "in carvetrace-protocol/src/test/java/io/carvetrace/protocol/content/.",
        file=sys.stderr,
    )
    raise NotImplementedError("post-09.06 work")


if __name__ == "__main__":
    sys.exit(main())
