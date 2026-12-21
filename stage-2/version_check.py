#!/usr/bin/env python3
"""Independent version grammar and ordering examples from the stage-2 contract."""
import itertools
import service

assertions = 0
for ecosystem, versions in {
    "plain": ["0.0.0", "1.0.0", "1.9.0", "1.10.0", "2.0.0"],
    "wren": ["1.0.0-a", "1.0.0-a.1", "1.0.0-a.2", "1.0.0-1", "1.0.0-1+a", "1.0.0-1+b", "1.0.0-2", "1.0.0"],
    "heron": ["1.0.dev0", "1.0a0", "1.0b0", "1.0rc0", "1.0", "1.0.0", "1.0.post0", "1!0.0"],
    "crane": ["0:1.0~rc1", "1.0", "1.0-0", "1.0-00", "1.0-1", "1.0a", "1.0+dfsg", "1:0.0"],
}.items():
    for version in versions:
        service.version(version, ecosystem)
        assertions += 1
    for left, right in zip(versions, versions[1:]):
        assert service.ver(left, ecosystem) <= service.ver(right, ecosystem), (ecosystem, left, right)
        assertions += 1

for ecosystem, equivalent in {
    "wren": [("1.0.0+a", "1.0.0+b"), ("1.0.0-rc.1+a", "1.0.0-rc.1")],
    "heron": [("1.0", "1.0.0.0.0"), ("1", "1.0.0")],
    "crane": [("1.0", "1.0-0"), ("1.0-00", "1.0-0")],
}.items():
    for left, right in equivalent:
        assert service.ver(left, ecosystem) == service.ver(right, ecosystem), (left, right)
        assertions += 1

invalid = {
    "plain": ["1.0", "01.0.0", "1.0.0+meta"],
    "wren": ["1.0.0-01", "1.0.0-", "1.0.0+", "1.0.0-01+build", "1.0.0_rc1"],
    "heron": ["1.2.3.4.5.6", "1.0c1", "1.0.post01", "1.0.dev"],
    "crane": [":1.0", "a1.0", "1.0-1234567890", "1.0_bad"],
}
for ecosystem, versions in invalid.items():
    for value in versions:
        try:
            service.version(value, ecosystem)
        except service.Error as e:
            assert e.status == 422
            assertions += 1
        else:
            raise AssertionError((ecosystem, value))
for ecosystem in service.ECOSYSTEMS:
    try:
        service.version("1.0.0" + "x" * 65, ecosystem)
    except service.Error:
        assertions += 1
    else:
        raise AssertionError(ecosystem)
print(f"Version checks: {assertions} assertions")
