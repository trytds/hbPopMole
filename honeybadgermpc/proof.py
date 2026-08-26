"""Improved batched Bulletproof/IPA used by hbPolyCommit.

The recursive IPA engine remains in :mod:`honeybadgermpc.proofs`. This module
defines hbPopMole's Fiat--Shamir transcript and typed proof objects.
"""

from dataclasses import dataclass
from pickle import dumps

from pypairing import ZR

from honeybadgermpc.proofs import (
    prove_double_batch_inner_product_one_known_but_differenter,
    prove_inner_product_one_known,
    verify_double_batch_inner_product_one_known_but_differenter,
    verify_inner_product_one_known,
)


@dataclass(frozen=True)
class BatchEvaluationProof:
    degree: int
    rho: object
    products: tuple
    ipa: object


@dataclass(frozen=True)
class ZeroInnerProductProof:
    vector_length: int
    ipa: object


class BatchBulletproof:
    """Fiat--Shamir batched IPA for paired polynomial evaluations."""

    DOMAIN = b"hbpopmole-batch-bulletproof-v1"

    @classmethod
    def _rho(cls, commitments, degree, gs, hs, u):
        rho = ZR.hash(dumps((
            cls.DOMAIN, tuple(commitments), degree,
            tuple(gs[:degree + 1]), tuple(hs[:degree + 1]), u,
        )))
        return rho if rho != ZR(0) else ZR(1)

    @classmethod
    def prove_evaluations(cls, coefficient_pairs, commitments, points,
                          degree, gs, hs, u):
        coefficient_pairs = tuple(coefficient_pairs)
        commitments = tuple(commitments)
        if not coefficient_pairs or len(coefficient_pairs) != len(commitments):
            raise ValueError("one commitment is required per coefficient pair")
        width = degree + 1
        rho = cls._rho(commitments, degree, gs, hs, u)
        vectors = []
        for ordinary, hatted in coefficient_pairs:
            if len(ordinary) != width or len(hatted) != width:
                raise ValueError("coefficient vector does not match degree")
            vectors.append(list(ordinary) + list(hatted))
        relations = []
        for point in points:
            powers = [point ** exponent for exponent in range(width)]
            relations.append(powers + [rho * value for value in powers])
        returned, products, proofs = (
            prove_double_batch_inner_product_one_known_but_differenter(
                vectors, relations, comms=list(commitments),
                crs=[list(gs[:width]) + list(hs[:width]), u],
            )
        )
        if tuple(returned) != commitments:
            raise AssertionError("IPA changed the supplied commitments")
        return tuple(
            BatchEvaluationProof(degree, rho, tuple(products[index]), proof)
            for index, proof in enumerate(proofs)
        )

    @classmethod
    def verify_evaluations(cls, commitments, point, evaluations,
                           hatted_evaluations, proof, gs, hs, u):
        commitments = tuple(commitments)
        if len(evaluations) != len(commitments):
            return False
        if len(hatted_evaluations) != len(commitments):
            return False
        degree, rho = proof.degree, proof.rho
        if rho != cls._rho(commitments, degree, gs, hs, u):
            return False
        expected = tuple(
            value + rho * value_hat
            for value, value_hat in zip(evaluations, hatted_evaluations)
        )
        if expected != proof.products:
            return False
        width = degree + 1
        powers = [point ** exponent for exponent in range(width)]
        relation = powers + [rho * value for value in powers]
        ipa, treeparts = proof.ipa
        return verify_double_batch_inner_product_one_known_but_differenter(
            list(commitments), list(proof.products), relation, ipa, treeparts,
            crs=[list(gs[:width]) + list(hs[:width]), u],
        )

    @staticmethod
    def prove_zero_product(vector, relation, commitment, generators, u):
        returned, product, ipa = prove_inner_product_one_known(
            list(vector), list(relation), comm=commitment,
            crs=[list(generators), u],
        )
        if returned != commitment or product != ZR(0):
            raise ValueError("cross-layer relation is not zero")
        return ZeroInnerProductProof(len(vector), ipa)

    @staticmethod
    def verify_zero_product(commitment, relation, proof, generators, u):
        if proof.vector_length != len(relation):
            return False
        return verify_inner_product_one_known(
            commitment, ZR(0), list(relation), proof.ipa,
            crs=[list(generators), u],
        )


__all__ = [
    "BatchBulletproof", "BatchEvaluationProof", "ZeroInnerProductProof",
]
