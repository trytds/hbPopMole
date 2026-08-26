"""Algorithm 3: Dual-Committee ACSS (DCACSS)."""

from dataclasses import dataclass
from enum import IntEnum
from hashlib import sha256
from pickle import dumps

class DCACSSMessageType(IntEnum):
    ANCHOR = 1


@dataclass(frozen=True)
class AnchorCertificate:
    sid: str
    digest: bytes
    committee: str
    senders: tuple


@dataclass
class DualCommitteeState:
    """Algorithm 3 output: independent ACSS states with common anchors."""
    sid: str
    anchors: tuple
    old_state: object
    new_state: object
    old_certificate: AnchorCertificate = None
    new_certificate: AnchorCertificate = None


class DCACSS:
    """Algorithm 3 state/certificate implementation.

    It does not inherit the historical single-committee ``avss`` class:
    Algorithm 3 is two paper ACSS states plus cross-committee certificates.
    """

    @staticmethod
    def anchor_digest(sid, anchors):
        return sha256(dumps((str(sid), tuple(anchors)))).digest()

    @classmethod
    def prepare_dual_state(cls, sid, values, old_acss, new_acss):
        """Algorithm 3 Lines 1--2: run both ACSS dealers against common K_j.

        Their nonconstant coefficients and recovery states remain independent;
        old/new committee parameters, including d and d', may differ.
        """
        secrets, secrets_hat = tuple(values[0]), tuple(values[1])
        if not secrets or len(secrets) != len(secrets_hat):
            raise ValueError("DCACSS requires equally-sized secret pairs")
        anchors = tuple(
            old_acss.g ** secret * old_acss.h ** secret_hat
            for secret, secret_hat in zip(secrets, secrets_hat)
        )
        old_state = old_acss.prepare_dealer_state(
            f"{sid}|0", values, anchors=anchors
        )
        new_state = new_acss.prepare_dealer_state(
            f"{sid}|1", values, anchors=anchors
        )
        if old_state.public.anchors != new_state.public.anchors:
            raise ValueError("the two ACSS states do not share an anchor")
        return DualCommitteeState(
            str(sid), anchors, old_state, new_state
        )

    @classmethod
    def certify(cls, dual_state, committee, senders, threshold):
        """Algorithm 3 Lines 3--10: form a cross-committee anchor certificate."""
        # Lines 3--10: authenticated sender identities model matching ANCHOR
        # messages from the opposite committee.
        distinct = tuple(sorted(set(senders)))
        if len(distinct) < threshold + 1:
            raise ValueError("not enough cross-committee ANCHOR messages")
        if committee not in ("old", "new"):
            raise ValueError("committee must be 'old' or 'new'")
        certificate = AnchorCertificate(
            dual_state.sid,
            cls.anchor_digest(dual_state.sid, dual_state.anchors),
            committee,
            distinct,
        )
        if committee == "old":
            dual_state.old_certificate = certificate
        else:
            dual_state.new_certificate = certificate
        return certificate

    @classmethod
    def verify_certificate(cls, dual_state, certificate, threshold):
        return (
            certificate.sid == dual_state.sid
            and certificate.digest == cls.anchor_digest(
                dual_state.sid, dual_state.anchors
            )
            and len(set(certificate.senders)) >= threshold + 1
        )


__all__ = [
    "AnchorCertificate", "DCACSS", "DCACSSMessageType",
    "DualCommitteeState",
]
