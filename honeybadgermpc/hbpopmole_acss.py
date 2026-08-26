"""Algorithms 1 and 2: hbPopMole-ACSS paper-level state and recovery."""

from dataclasses import dataclass
from enum import IntEnum
from math import ceil
from pickle import dumps

class ACSSMessageType(IntEnum):
    OK = 1
    READY = 2
    COMPLAIN = 3
    REC = 4


@dataclass(frozen=True)
class ACSSPublicState:
    """Reliably broadcast ``pub`` from Algorithm 1 Lines 7 and 15."""
    sid: str
    batch_size: int
    t: int
    degree: int
    beta: tuple
    anchors: tuple
    data_commitments: tuple
    mask_commitments: tuple
    recovery_commitments: tuple
    cross_layer_commitments: tuple
    cross_layer_proofs: tuple
    cross_layer_challenges: tuple


@dataclass
class ACSSLocalState:
    """Payload retained by one party after Algorithm 1 Line 28.

    Recovery evaluations use ``[target][block]`` indexing, so holder ``k``
    can later answer a REC request with Q_target,block(k).
    """
    party_id: int
    shares: tuple
    shares_hat: tuple
    mask_shares: tuple
    mask_shares_hat: tuple
    recovery_evaluations: tuple
    recovery_evaluations_hat: tuple
    public: ACSSPublicState
    data_evaluation_proof: object = None
    mask_evaluation_proof: object = None
    recovery_evaluation_proof: object = None
    certificate: object = None


@dataclass
class ACSSDealerState:
    """Dealer-only witness state; polynomial coefficients are never public."""
    public: ACSSPublicState
    local_states: dict
    data_polynomials: tuple
    data_polynomials_hat: tuple
    mask_polynomials: tuple
    mask_polynomials_hat: tuple
    recovery_polynomials: tuple
    recovery_polynomials_hat: tuple


class HbPopMoleACSS:
    """Algorithms 1--2 state/proof implementation.

    This paper implementation is intentionally independent from the historical
    ``acss_ped_lt_batch`` transport. That module imports Curve25519 helpers not
    provided by the repository's BLS12-381 build and does not serialize the
    complete Algorithm 1 recovery state.
    """

    def _anchor(self, secret, secret_hat):
        return self.g ** secret * self.h ** secret_hat

    @staticmethod
    def _coefficients(polynomial, length, zero):
        return list(polynomial.coeffs) + [zero] * (length - len(polynomial.coeffs))

    def _cross_layer_proofs(self, data, data_hat, masks, masks_hat,
                            recovery, recovery_hat, data_coms, mask_coms,
                            recovery_coms, beta):
        """Algorithm 1 Lines 7--11: one logarithmic CL proof per target.

        rho aggregates packed positions, lambda aggregates blocks, and xi
        aggregates ordinary/hatted components.  The exhaustive verifier below
        is only a test oracle; protocol messages carry this IPA proof.

        Security note: before using this on an untrusted transport, C_cl must
        be cryptographically derived/bound to C^Phi, C^A, and C^Q.  An
        independently supplied dealer commitment is not sufficient.
        """
        rho, lambdas, xi, q_alpha = self._derive_cross_layer_challenges(
            data_coms, mask_coms, recovery_coms, beta
        )

        length = self.degree + 1
        zero = self.field(0)
        commitments, proofs = [], []
        generators = self.poly_commit.cross_layer_generators(length)
        for target_index, target in enumerate(self.receiver_ids):
            a = [zero] * length
            a_hat = [zero] * length
            b = [zero] * length
            b_hat = [zero] * length
            derived_data = self.G1.identity()
            derived_recovery = self.G1.identity()
            for block, block_weight in enumerate(lambdas):
                for offset, position_weight in enumerate(rho):
                    index = block * (self.t + 1) + offset
                    if index >= len(data):
                        continue
                    weight = block_weight * position_weight
                    derived_data *= (
                        data_coms[index] * mask_coms[index]
                    ) ** weight
                    psi = data[index] + masks[index]
                    psi_hat = data_hat[index] + masks_hat[index]
                    for k, coefficient in enumerate(
                            self._coefficients(psi, length, zero)):
                        a[k] += weight * coefficient
                    for k, coefficient in enumerate(
                            self._coefficients(psi_hat, length, zero)):
                        a_hat[k] += weight * coefficient
                q_poly = recovery[target_index][block]
                q_poly_hat = recovery_hat[target_index][block]
                derived_recovery *= (
                    recovery_coms[target_index][block] ** block_weight
                )
                for k, coefficient in enumerate(
                        self._coefficients(q_poly, length, zero)):
                    b[k] += block_weight * coefficient
                for k, coefficient in enumerate(
                        self._coefficients(q_poly_hat, length, zero)):
                    b_hat[k] += block_weight * coefficient
            relation_data = []
            target_x = self.field(target + 1)
            for power in range(length):
                relation_data.append(target_x ** power)
            relation_q = [-value for value in q_alpha]
            vector = a + a_hat + b + b_hat
            relation = (
                relation_data
                + [xi * value for value in relation_data]
                + relation_q
                + [xi * value for value in relation_q]
            )
            # Algorithm 1 Line 11: derive C_cl from already-fixed layer
            # commitments. Recovery uses an independent generator domain, so
            # this product binds both halves of the IPA witness.
            derived = derived_data * derived_recovery
            if self.poly_commit.commit_vector(vector, generators) != derived:
                raise AssertionError("derived cross-layer commitment mismatch")
            commitment, proof = self.poly_commit.prove_zero_inner_product(
                vector, relation, commitment=derived, generators=generators
            )
            commitments.append(commitment)
            proofs.append(proof)
        return tuple(commitments), tuple(proofs), (
            tuple(rho), tuple(lambdas), xi, tuple(q_alpha)
        )

    def _derive_cross_layer_challenges(self, data_coms, mask_coms,
                                       recovery_coms, beta):
        # Algorithm 1 Line 7: commitments are fixed before Fiat--Shamir.
        transcript = dumps((data_coms, mask_coms, recovery_coms, beta))
        rho = [self.field.hash(transcript + dumps(("rho", r)))
                 for r in range(self.t + 1)]
        block_count = len(recovery_coms[0])
        lambdas = [self.field.hash(transcript + dumps(("lambda", block)))
                   for block in range(block_count)]
        xi = self.field.hash(transcript + b"xi")
        length = self.degree + 1
        zero = self.field(0)
        q_alpha = []
        for power in range(length):
            value = zero
            if power <= self.t:
                for weight, packing_x in zip(rho, beta):
                    value += weight * packing_x ** power
            q_alpha.append(value)

        return tuple(rho), tuple(lambdas), xi, tuple(q_alpha)

    def prepare_dealer_state(self, sid, values, anchors=None, beta=None):
        """Algorithm 1, Lines 1--15: create data, mask and packed recovery."""
        secrets, secrets_hat = tuple(values[0]), tuple(values[1])
        if len(secrets) != len(secrets_hat) or not secrets:
            raise ValueError("ACSS requires equally-sized, non-empty secret pairs")
        q = self.t + 1
        beta = tuple(beta or (self.field(i + 1) for i in range(q)))
        if len(beta) != q or len(set(map(str, beta))) != q:
            raise ValueError("beta must contain t+1 distinct packing points")

        expected = tuple(self._anchor(s, sh) for s, sh in zip(secrets, secrets_hat))
        if anchors is not None and tuple(anchors) != expected:
            raise ValueError("constant terms do not match supplied anchors")
        anchors = expected

        # Algorithm 1 Lines 2--4: degree-d data and independent degree-t masks.
        data = tuple(self.poly.random(self.degree, s) for s in secrets)
        data_hat = tuple(self.poly.random(self.degree, s) for s in secrets_hat)
        masks = tuple(self.poly.random(self.t) for _ in secrets)
        masks_hat = tuple(self.poly.random(self.t) for _ in secrets)
        masked = tuple(phi + alpha for phi, alpha in zip(data, masks))
        masked_hat = tuple(phi + alpha for phi, alpha in zip(data_hat, masks_hat))

        # Lines 5--6: each degree-t Q packs t+1 high-threshold evaluations.
        block_count = ceil(len(secrets) / q)
        recovery, recovery_hat = [], []
        for target in self.receiver_ids:
            x = self.field(target + 1)
            blocks, blocks_hat = [], []
            for block in range(block_count):
                points, points_hat = [], []
                for offset, packing_x in enumerate(beta):
                    index = block * q + offset
                    value = masked[index](x) if index < len(masked) else self.field(0)
                    value_hat = masked_hat[index](x) if index < len(masked_hat) else self.field(0)
                    points.append((packing_x, value))
                    points_hat.append((packing_x, value_hat))
                blocks.append(self.poly.interpolate(points))
                blocks_hat.append(self.poly.interpolate(points_hat))
            recovery.append(tuple(blocks))
            recovery_hat.append(tuple(blocks_hat))

        # All layers use hbPolyCommit; the recovery layer is domain-separated
        # so C_cl can be derived soundly from the fixed public commitments.
        data_coms = tuple(self.poly_commit.commit(a, b) for a, b in zip(data, data_hat))
        mask_coms = tuple(self.poly_commit.commit(a, b) for a, b in zip(masks, masks_hat))
        recovery_coms = tuple(tuple(
            self.poly_commit.commit(a, b, layer="recovery")
            for a, b in zip(blocks, blocks_hat)
        ) for blocks, blocks_hat in zip(recovery, recovery_hat))
        cl_coms, cl_proofs, cl_challenges = self._cross_layer_proofs(
            data, data_hat, masks, masks_hat, recovery, recovery_hat,
            data_coms, mask_coms, recovery_coms, beta,
        )
        public = ACSSPublicState(
            str(sid), len(secrets), self.t, self.degree, beta, anchors,
            data_coms, mask_coms, recovery_coms, cl_coms, cl_proofs,
            cl_challenges,
        )

        # Algorithm 1 Lines 12--17: the improved batch Bulletproof proves all
        # paired evaluations destined for one holder. Data uses degree d;
        # masks and packed recovery polynomials use degree t.
        holder_points = tuple(
            self.field(holder + 1) for holder in self.receiver_ids
        )
        data_eval_proofs = self.poly_commit.double_batch_create_witness(
            data, data_hat, points=holder_points
        )
        mask_eval_proofs = self.poly_commit.double_batch_create_witness(
            masks, masks_hat, points=holder_points
        )
        flat_recovery = tuple(
            polynomial for target_blocks in recovery
            for polynomial in target_blocks
        )
        flat_recovery_hat = tuple(
            polynomial for target_blocks in recovery_hat
            for polynomial in target_blocks
        )
        recovery_eval_proofs = self.poly_commit.double_batch_create_witness(
            flat_recovery, flat_recovery_hat, points=holder_points,
            layer="recovery",
        )

        local_states = {}
        for holder_position, holder in enumerate(self.receiver_ids):
            x = self.field(holder + 1)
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
        return ACSSDealerState(
            public, local_states, data, data_hat, masks, masks_hat,
            tuple(recovery), tuple(recovery_hat),
        )

    def verify_dealer_state(self, state):
        """Verify Algorithm 1's data/mask/recovery cross-layer relation.

        The production transcript compresses these equations with the paper's
        aggregated IPA.  This reference verifier checks every equation and is
        also used to test the optimized proof implementation.
        """
        public = state.public
        if not self.verify_cross_layer_proofs(public):
            return False
        if public.t != self.t or public.degree != self.degree:
            return False
        if public.batch_size != len(state.data_polynomials):
            return False
        for index, (phi, phi_hat, alpha, alpha_hat) in enumerate(zip(
                state.data_polynomials, state.data_polynomials_hat,
                state.mask_polynomials, state.mask_polynomials_hat)):
            if len(phi.coeffs) > self.degree + 1 or len(phi_hat.coeffs) > self.degree + 1:
                return False
            if len(alpha.coeffs) > self.t + 1 or len(alpha_hat.coeffs) > self.t + 1:
                return False
            if self._anchor(phi(self.field(0)), phi_hat(self.field(0))) != public.anchors[index]:
                return False
            if self.poly_commit.commit(phi, phi_hat) != public.data_commitments[index]:
                return False
            if self.poly_commit.commit(alpha, alpha_hat) != public.mask_commitments[index]:
                return False
        q = self.t + 1
        for target_index, target in enumerate(self.receiver_ids):
            x = self.field(target + 1)
            for block, (recovery, recovery_hat) in enumerate(zip(
                    state.recovery_polynomials[target_index],
                    state.recovery_polynomials_hat[target_index])):
                if len(recovery.coeffs) > q or len(recovery_hat.coeffs) > q:
                    return False
                if self.poly_commit.commit(
                        recovery, recovery_hat, layer="recovery") != (
                            public.recovery_commitments[target_index][block]):
                    return False
                for offset, packing_x in enumerate(public.beta):
                    index = block * q + offset
                    if index >= public.batch_size:
                        break
                    expected = state.data_polynomials[index](x) + state.mask_polynomials[index](x)
                    expected_hat = (
                        state.data_polynomials_hat[index](x)
                        + state.mask_polynomials_hat[index](x)
                    )
                    if recovery(packing_x) != expected:
                        return False
                    if recovery_hat(packing_x) != expected_hat:
                        return False
        for local_state in state.local_states.values():
            if not self.verify_local_state(local_state):
                return False
        return True

    def verify_local_state(self, state):
        """Verify Algorithm 1's three improved batch Bulletproof layers."""
        public = state.public
        point = self.field(state.party_id + 1)
        if not self.poly_commit.batch_verify_eval(
                public.data_commitments, point, state.shares,
                state.shares_hat, state.data_evaluation_proof,
                degree=public.degree):
            return False
        if not self.poly_commit.batch_verify_eval(
                public.mask_commitments, point, state.mask_shares,
                state.mask_shares_hat, state.mask_evaluation_proof,
                degree=public.t):
            return False
        recovery_commitments = tuple(
            commitment for blocks in public.recovery_commitments
            for commitment in blocks
        )
        recovery_values = tuple(
            value for target_values in state.recovery_evaluations
            for value in target_values
        )
        recovery_values_hat = tuple(
            value for target_values in state.recovery_evaluations_hat
            for value in target_values
        )
        return self.poly_commit.batch_verify_eval(
            recovery_commitments, point, recovery_values,
            recovery_values_hat, state.recovery_evaluation_proof,
            degree=public.t, layer="recovery",
        )

    def verify_cross_layer_proofs(self, public):
        """Verify the logarithmic CL proofs carried by the public transcript."""
        challenges = self._derive_cross_layer_challenges(
            public.data_commitments, public.mask_commitments,
            public.recovery_commitments, public.beta,
        )
        if challenges != public.cross_layer_challenges:
            return False
        _, _, xi, q_rho = challenges
        length = public.degree + 1
        generators = self.poly_commit.cross_layer_generators(length)
        for target, commitment, proof in zip(
                self.receiver_ids, public.cross_layer_commitments,
                public.cross_layer_proofs):
            target_x = self.field(target + 1)
            powers = [target_x ** power for power in range(length)]
            neg_q = [-value for value in q_rho]
            relation = (
                powers + [xi * value for value in powers]
                + neg_q + [xi * value for value in neg_q]
            )
            if not self.poly_commit.verify_zero_inner_product(
                    commitment, relation, proof, generators=generators):
                return False
        return True

    def recover(self, target_id, helper_states):
        """Algorithm 2, Lines 8--19: recover with t+1 helper states."""
        helpers = list(helper_states)
        if len(helpers) < self.t + 1:
            raise ValueError("packed recovery requires at least t+1 helpers")
        helpers = helpers[:self.t + 1]
        public = helpers[0].public
        if any(state.public != public for state in helpers):
            raise ValueError("helpers refer to different ACSS transcripts")
        target_index = self.receiver_ids.index(target_id)
        target_x = self.field(target_id + 1)

        # Algorithm 2 Line 16: recover degree-t auxiliary masks first.
        masks, masks_hat = [], []
        for index in range(public.batch_size):
            masks.append(self.poly.interpolate_at([
                (self.field(state.party_id + 1), state.mask_shares[index])
                for state in helpers
            ], target_x))
            masks_hat.append(self.poly.interpolate_at([
                (self.field(state.party_id + 1), state.mask_shares_hat[index])
                for state in helpers
            ], target_x))

        # Lines 14--18: recover Q with t+1 helpers, decode beta, subtract A.
        shares, shares_hat = [], []
        for block in range(ceil(public.batch_size / (self.t + 1))):
            q_poly = self.poly.interpolate([
                (self.field(state.party_id + 1), state.recovery_evaluations[target_index][block])
                for state in helpers
            ])
            q_poly_hat = self.poly.interpolate([
                (self.field(state.party_id + 1), state.recovery_evaluations_hat[target_index][block])
                for state in helpers
            ])
            for offset, packing_x in enumerate(public.beta):
                index = block * (self.t + 1) + offset
                if index >= public.batch_size:
                    break
                shares.append(q_poly(packing_x) - masks[index])
                shares_hat.append(q_poly_hat(packing_x) - masks_hat[index])
        return tuple(shares), tuple(shares_hat)


__all__ = [
    "ACSSDealerState", "ACSSLocalState", "ACSSMessageType",
    "ACSSPublicState", "HbPopMoleACSS",
]
