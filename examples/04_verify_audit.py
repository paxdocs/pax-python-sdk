"""Verify the newest audit batch end to end, offline checks only."""

from pax_api import PaxClient

pax = PaxClient()
batch = pax.audit_latest_batch()["data"]
for seq in range(batch["first_seq"], batch["last_seq"] + 1):
    r = pax.verify_audit_event(seq)
    print(seq, "OK" if r["ok"] else r["reason"])
