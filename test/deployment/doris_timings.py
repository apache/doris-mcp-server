# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Summarize pytest call times separately from fixture and transport startup."""

import sys
import xml.etree.ElementTree as ET
from collections import defaultdict


def main(path: str) -> None:
    suite = ET.parse(path).find("testsuite")
    durations = defaultdict(lambda: defaultdict(float))
    contracts = 0.0
    print("### Doris single-node tests\n")
    print(f"pytest wall time including setup and teardown: {suite.attrib['time']} s\n")
    if any(int(suite.attrib[k]) for k in ("failures", "errors", "skipped")):
        print("Incomplete run. See the pytest log for failed or skipped cases.")
        return
    for case in suite.iter("testcase"):
        elapsed = float(case.attrib["time"])
        if case.attrib["classname"].endswith(".TestContracts"):
            contracts += elapsed
        else:
            name, params = case.attrib["name"].removesuffix("]").split("[")
            transport = params.split("-")[0]
            durations[name.removeprefix("test_")][transport] += elapsed
    print(f"Direct SQL and HTTP checks: {contracts:.3f} s\n")
    print(
        "Test body seconds, including discovery, assertions and retries. Search sums all three modes.\n"
    )
    print("| Child | stdio | HTTP |\n|---|---:|---:|")
    for name, times in durations.items():
        print(f"| `{name}` | {times['stdio']:.3f} | {times['http']:.3f} |")
    print(
        "| Total | "
        + " | ".join(
            f"{sum(t[mode] for t in durations.values()):.3f}"
            for mode in ("stdio", "http")
        )
        + " |"
    )


if __name__ == "__main__":
    main(sys.argv[1])
