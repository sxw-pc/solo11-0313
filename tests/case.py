"""Independent test setup for the instrument-decommissioning log."""
from .support import Workbench


class Compaction(Workbench):
    stream = "field-instruments"
    historian = {"grant_id": "archive-duty", "holder": "records", "epoch": 1}
    replica = {"grant_id": "backup-duty", "holder": "vault", "epoch": 1}
    reader = {"grant_id": "shift-duty", "holder": "shift-a", "epoch": 1}
    custodian = {"authority": "custodian", "holder": "operations"}
    device = {"authority": "eraser", "holder": "disk-7"}

    def seed(self):
        self.decide("value_appended", "append", stream=self.stream, segment="old", expected_offset=0,
                    key="probe", value="online")
        self.decide("tombstone_appended", "append", stream=self.stream, segment="old", expected_offset=1,
                    key="probe", value=None)
        manifest = self.decide("sealed", "seal", stream=self.stream, segment="old", expected_last=1)["manifest"]
        self.decide("value_appended", "append", stream=self.stream, segment="new", expected_offset=2,
                    key="pump", value="online")
        self.decide("custodian_appointed", "appoint", stream=self.stream, role="custodian", **self.custodian)
        self.decide("device_appointed", "appoint", stream=self.stream, role="device", **self.device)
        self.admit("historian", self.historian)
        return manifest

    def admit(self, role, party, start=0):
        return self.decide(f"{role}_granted", "grant", stream=self.stream, role=role, start=start,
                           grant_id=party["grant_id"], holder=party["holder"])

    def archive(self, manifest):
        return self.decide("archive_preserved", "archive", segment="old", manifest=manifest, **self.historian)

    def issue(self, expected="deletion_issued", ticket="retire-1"):
        return self.decide(expected, "issue", stream=self.stream, through=1, ticket=ticket, **self.custodian)

    def erase(self, seal, expected="erasure_applied", ticket="retire-1"):
        return self.decide(expected, "erase", ticket=ticket, seal=seal, **self.device)

    def reconcile(self, receipt, expected="retirement_committed", ticket="retire-1"):
        return self.decide(expected, "reconcile", ticket=ticket, receipt=receipt, **self.custodian)
