"""Algorithm 4: hbDPSS state extraction, masking and derivation."""

from dataclasses import dataclass
from enum import IntEnum
from math import ceil

from honeybadgermpc.hbpopmole_acss import (
    ACSSDealerState, ACSSLocalState, ACSSPublicState,
)


class HbDPSSMessageType(IntEnum):
    COMPLETION = 1
    MVBA_OUTPUT = 2
    MASK = 3
    PACKED_OPEN = 4


@dataclass(frozen=True)
class MVBACertificate:
    selected_dealers: tuple
    evidence: tuple


@dataclass
class HbDPSSState:
    sid: str
    selected_dealers: tuple
    mvba_certificate: MVBACertificate
    masked_values: tuple
    masked_values_hat: tuple
    refreshed_state: ACSSDealerState


@dataclass(frozen=True)
class ExtractedMask:
    """An extracted R/R' sharing including its auxiliary ACSS mask layer."""
    data: object
    data_hat: object
    auxiliary: object
    auxiliary_hat: object


class HbDPSS:
    """Algorithm 4 state transformation implementation.

    This class implements the paper state equations and deliberately does not
    inherit ``dpss_ped_ht_batch.HbDPSS``. The historical coroutine implements
    a different protocol and imports unavailable Curve25519 compatibility APIs.
    """

    # The state-transformation methods below implement the paper equations,
    # but the inherited asynchronous ``dpss`` transport is still the pre-paper
    # compatibility path.  Benchmarks must inspect this flag so legacy timings
    # cannot accidentally be reported as Algorithm 1--4 results.
    NETWORK_IMPLEMENTATION = "paper-reference-executor"

    # @staticmethod
    # def agree_completed(completed, required):
    #     """Algorithm 4 Lines 4--9: validate an MVBA-selected dealer set."""
    #     # Algorithm 4 Lines 4--9: MVBA admits only certified DCACSS outputs.
    #     valid = sorted(
    #         dealer for dealer, evidence in completed.items() if evidence is not None
    #     )
    #     if len(valid) < required:
    #         raise ValueError("not enough completed DCACSS instances")
    #     selected = tuple(valid[:required])
    #     return MVBACertificate(
    #         selected, tuple(completed[dealer] for dealer in selected)
    #     )

    @staticmethod
    def agree_completed(completed, required):
        """Algorithm 4 Lines 4--9: validate the MVBA-selected dealer set.

    completed maps dealer_id to its validated DCACSS completion evidence.
    Only dealers with non-None evidence may be selected by MVBA.
    """
        if required <= 0:
            raise ValueError("required dealer count must be positive")

        valid_dealers = sorted(
        dealer_id
        for dealer_id, evidence in completed.items()
        if evidence is not None
        )

        if len(valid_dealers) < required:
            raise ValueError(
            "not enough completed DCACSS instances: "
            f"required={required}, available={len(valid_dealers)}"
        )

        selected_dealers = tuple(valid_dealers[:required])

        return MVBACertificate(
            selected_dealers=selected_dealers,
            evidence=tuple(
            completed[dealer_id]
            for dealer_id in selected_dealers
        ),
    )

    @staticmethod
    def _linear_combination(polynomials, coefficients):
        """Apply one extraction row to aligned polynomial states.

    The repository Polynomial.__mul__ accepts another Polynomial, not a
    field scalar. Therefore each hyper-invertible-matrix coefficient is
    represented as a constant polynomial before multiplication.
    """
        if len(polynomials) != len(coefficients) or not polynomials:
            raise ValueError("invalid extraction dimensions")

        def scale(polynomial, coefficient):
            constant_polynomial = polynomial.__class__([coefficient])
            return polynomial * constant_polynomial

        result = scale(polynomials[0], coefficients[0])
        for polynomial, coefficient in zip(
            polynomials[1:], coefficients[1:]):
            result += scale(polynomial, coefficient)
        return result

    # @staticmethod
    # def _linear_combination(polynomials, coefficients):
    #     if len(polynomials) != len(coefficients) or not polynomials:
    #         raise ValueError("invalid extraction dimensions")
    #     result = polynomials[0] * coefficients[0]
    #     for polynomial, coefficient in zip(polynomials[1:], coefficients[1:]):
    #         result += polynomial * coefficient
    #     return result

    @staticmethod
    def _linear_combination(polynomials, coefficients):
        """Apply one extraction row to aligned polynomial states."""
        if len(polynomials) != len(coefficients) or not polynomials:
            raise ValueError("invalid extraction dimensions")

        def scale(polynomial, coefficient):
            constant_polynomial = polynomial.__class__([coefficient])
            return polynomial * constant_polynomial

        result = scale(polynomials[0], coefficients[0])

        for polynomial, coefficient in zip(
                polynomials[1:], coefficients[1:]):
            result += scale(polynomial, coefficient)

        return result

    @classmethod
    def extract_mask_pair(cls, dual_states, coefficients, output_index=0):
        """Algorithm 4 Lines 10--12: extraction with identical coefficients."""
        # Lines 10--12: use identical H rows for ordinary, hatted, auxiliary,
        # and derived recovery components; otherwise r_j = r'_j is lost.
        states = list(dual_states)
        if not states:
            raise ValueError("at least one DCACSS state is required")
        if len(states) != len(coefficients):
            raise ValueError("one extraction coefficient is required per dealer")
        old_batches = [state.old_state.data_polynomials for state in states]
        new_batches = [state.new_state.data_polynomials for state in states]
        old_batches_hat = [state.old_state.data_polynomials_hat for state in states]
        new_batches_hat = [state.new_state.data_polynomials_hat for state in states]
        old_aux = [state.old_state.mask_polynomials for state in states]
        new_aux = [state.new_state.mask_polynomials for state in states]
        old_aux_hat = [state.old_state.mask_polynomials_hat for state in states]
        new_aux_hat = [state.new_state.mask_polynomials_hat for state in states]
        if any(output_index >= len(batch) for batch in old_batches + new_batches):
            raise ValueError("extraction output is outside a dealer batch")
        old = cls._linear_combination(
            [batch[output_index] for batch in old_batches], coefficients
        )
        new = cls._linear_combination(
            [batch[output_index] for batch in new_batches], coefficients
        )
        old_hat = cls._linear_combination(
            [batch[output_index] for batch in old_batches_hat], coefficients
        )
        new_hat = cls._linear_combination(
            [batch[output_index] for batch in new_batches_hat], coefficients
        )
        old_a = cls._linear_combination(
            [batch[output_index] for batch in old_aux], coefficients
        )
        new_a = cls._linear_combination(
            [batch[output_index] for batch in new_aux], coefficients
        )
        old_a_hat = cls._linear_combination(
            [batch[output_index] for batch in old_aux_hat], coefficients
        )
        new_a_hat = cls._linear_combination(
            [batch[output_index] for batch in new_aux_hat], coefficients
        )
        if old(cls._field_zero(old)) != new(cls._field_zero(new)):
            raise ValueError("DCACSS extraction broke the common constant")
        if old_hat(cls._field_zero(old_hat)) != new_hat(cls._field_zero(new_hat)):
            raise ValueError("hatted DCACSS extraction broke the common constant")
        return (
            ExtractedMask(old, old_hat, old_a, old_a_hat),
            ExtractedMask(new, new_hat, new_a, new_a_hat),
        )

    @classmethod
    def extract_mask_batches(cls, dual_states, extraction_rows, batch_size):
        """Apply hyper-invertible rows to all selected DCACSS contributions."""
        states = list(dual_states)
        contributions = []
        for state in states:
            for index in range(len(state.old_state.data_polynomials)):
                contributions.append((state, index))
        if len(extraction_rows) < batch_size:
            raise ValueError("the extraction matrix has too few output rows")
        old_masks, new_masks = [], []
        for row in extraction_rows[:batch_size]:
            if len(row) != len(contributions):
                raise ValueError("extraction row width does not match contributions")

            def combine(side, component):
                polynomials = []
                for state, index in contributions:
                    acss_state = getattr(state, f"{side}_state")
                    polynomials.append(getattr(acss_state, component)[index])
                return cls._linear_combination(polynomials, row)

            old = ExtractedMask(
                combine("old", "data_polynomials"),
                combine("old", "data_polynomials_hat"),
                combine("old", "mask_polynomials"),
                combine("old", "mask_polynomials_hat"),
            )
            new = ExtractedMask(
                combine("new", "data_polynomials"),
                combine("new", "data_polynomials_hat"),
                combine("new", "mask_polynomials"),
                combine("new", "mask_polynomials_hat"),
            )
            zero = cls._field_zero(old.data)
            if (old.data(zero) != new.data(zero)
                    or old.data_hat(zero) != new.data_hat(zero)):
                raise ValueError("extracted old/new mask constants differ")
            old_masks.append(old)
            new_masks.append(new)
        return tuple(old_masks), tuple(new_masks)

    @staticmethod
    def _field_zero(polynomial):
        return polynomial.field(0)

    @staticmethod
    def _constant_polynomial(poly_factory, value):
        return poly_factory([value])

    @classmethod
    def derive_refreshed_state(cls, sid, source_state, old_masks, new_masks,
                               new_acss):
        """Algorithm 4 Lines 13--32: open S+R and derive the new ACSS state."""
        if len(old_masks) != source_state.public.batch_size:
            raise ValueError("one old/new mask pair is required per secret")
        if len(new_masks) != len(old_masks):
            raise ValueError("old and new mask batches differ")

        # Phase 2: open M=S+R.  Neither S nor R is opened separately.
        masked_values, masked_values_hat = [], []
        data, data_hat, masks, masks_hat = [], [], [], []
        zero = new_acss.field(0)
        for index, (old_mask, new_mask) in enumerate(zip(old_masks, new_masks)):
            secret_poly = source_state.data_polynomials[index]
            secret_poly_hat = source_state.data_polynomials_hat[index]
            if (old_mask.data(zero) != new_mask.data(zero)
                    or old_mask.data_hat(zero) != new_mask.data_hat(zero)):
                raise ValueError("old/new masks must have identical constants")
            opened = secret_poly(zero) + old_mask.data(zero)
            opened_hat = secret_poly_hat(zero) + old_mask.data_hat(zero)
            masked_values.append(opened)
            masked_values_hat.append(opened_hat)
            # Phase 3 Lines 22--25: [S'] = M - [R']; its constant remains S.
            data.append(
                cls._constant_polynomial(new_acss.poly, opened) - new_mask.data
            )
            data_hat.append(
                cls._constant_polynomial(new_acss.poly, opened_hat)
                - new_mask.data_hat
            )
            # Algorithm 4 Line 26: A_S' = -A_R'.
            masks.append(-new_mask.auxiliary)
            masks_hat.append(-new_mask.auxiliary_hat)

        # Lines 26--31: derive a complete next-epoch packed recovery state.
        q = new_acss.t + 1
        beta = tuple(new_acss.field(i + 1) for i in range(q))
        recovery, recovery_hat = [], []
        for target in new_acss.receiver_ids:
            x = new_acss.field(target + 1)
            blocks, blocks_hat = [], []
            for block in range(ceil(len(data) / q)):
                points, points_hat = [], []
                for offset, packing_x in enumerate(beta):
                    index = block * q + offset
                    value = (
                        data[index](x) + masks[index](x)
                        if index < len(data) else zero
                    )
                    value_hat = (
                        data_hat[index](x) + masks_hat[index](x)
                        if index < len(data_hat) else zero
                    )
                    points.append((packing_x, value))
                    points_hat.append((packing_x, value_hat))
                blocks.append(new_acss.poly.interpolate(points))
                blocks_hat.append(new_acss.poly.interpolate(points_hat))
            recovery.append(tuple(blocks))
            recovery_hat.append(tuple(blocks_hat))

        anchors = tuple(
            new_acss.g ** poly(zero) * new_acss.h ** poly_hat(zero)
            for poly, poly_hat in zip(data, data_hat)
        )
        data_coms = tuple(
            new_acss.poly_commit.commit(a, b) for a, b in zip(data, data_hat)
        )
        mask_coms = tuple(
            new_acss.poly_commit.commit(a, b) for a, b in zip(masks, masks_hat)
        )
        recovery_coms = tuple(tuple(
            new_acss.poly_commit.commit(a, b, layer="recovery")
            for a, b in zip(blocks, blocks_hat)
        ) for blocks, blocks_hat in zip(recovery, recovery_hat))
        cl_coms, cl_proofs, cl_challenges = new_acss._cross_layer_proofs(
            tuple(data), tuple(data_hat), tuple(masks), tuple(masks_hat),
            tuple(recovery), tuple(recovery_hat), data_coms, mask_coms,
            recovery_coms, beta,
        )
        public = ACSSPublicState(
            str(sid), len(data), new_acss.t, new_acss.degree, beta, anchors,
            data_coms, mask_coms, recovery_coms, cl_coms, cl_proofs,
            cl_challenges,
        )
        holder_points = tuple(
            new_acss.field(holder + 1) for holder in new_acss.receiver_ids
        )
        data_eval_proofs = new_acss.poly_commit.double_batch_create_witness(
            tuple(data), tuple(data_hat), points=holder_points
        )
        mask_eval_proofs = new_acss.poly_commit.double_batch_create_witness(
            tuple(masks), tuple(masks_hat), points=holder_points
        )
        flat_recovery = tuple(
            polynomial for blocks in recovery for polynomial in blocks
        )
        flat_recovery_hat = tuple(
            polynomial for blocks in recovery_hat for polynomial in blocks
        )
        recovery_eval_proofs = (
            new_acss.poly_commit.double_batch_create_witness(
                flat_recovery, flat_recovery_hat, points=holder_points,
                layer="recovery",
            )
        )
        local_states = {}
        for holder_position, holder in enumerate(new_acss.receiver_ids):
            x = new_acss.field(holder + 1)
            local_states[holder] = ACSSLocalState(
                holder, tuple(p(x) for p in data), tuple(p(x) for p in data_hat),
                tuple(p(x) for p in masks), tuple(p(x) for p in masks_hat),
                tuple(tuple(p(x) for p in blocks) for blocks in recovery),
                tuple(tuple(p(x) for p in blocks) for blocks in recovery_hat),
                public,
                data_eval_proofs[holder_position],
                mask_eval_proofs[holder_position],
                recovery_eval_proofs[holder_position],
            )
        refreshed = ACSSDealerState(
            public, local_states, tuple(data), tuple(data_hat), tuple(masks),
            tuple(masks_hat), tuple(recovery), tuple(recovery_hat),
        )
        return tuple(masked_values), tuple(masked_values_hat), refreshed

    @classmethod
    def reshare_reference(cls, sid, source_state, completed_dual_states,
                          completion_evidence, extraction_rows, required,
                          new_acss):
        """Execute all three phases of Algorithm 4 on validated local states."""
        certificate = cls.agree_completed(completion_evidence, required)
        selected = [
            completed_dual_states[dealer]
            for dealer in certificate.selected_dealers
        ]
        old_masks, new_masks = cls.extract_mask_batches(
            selected, extraction_rows, source_state.public.batch_size
        )
        opened, opened_hat, refreshed = cls.derive_refreshed_state(
            sid, source_state, old_masks, new_masks, new_acss
        )
        return HbDPSSState(
            str(sid), certificate.selected_dealers, certificate,
            opened, opened_hat, refreshed,
        )


__all__ = [
    "ExtractedMask", "HbDPSS", "HbDPSSMessageType", "HbDPSSState",
    "MVBACertificate",
]
