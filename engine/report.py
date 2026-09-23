"""ENGINE-V0.1 report builder — Task 5 replaces build_report's body.

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# delta:    interim stub returning counters only; full spec §7 report
#           (agreement matrix, latency, integrity, disclaimer) lands in
#           Task 5 and the Task 4 tests above pin only emission schema.
"""


def build_report(tail):
    return {"counters": dict(tail.counters)}
