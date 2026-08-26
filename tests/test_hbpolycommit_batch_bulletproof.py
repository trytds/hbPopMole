"""Cryptographic correctness gates for hbPolyCommit and batch Bulletproof."""

import pytest


def _native():
    pairing = pytest.importorskip("pypairing")
    pytest.importorskip("honeybadgermpc.ntl._hbmpc_ntl_helpers")
    return pairing


def test_hbpolycommit_batch_proof_accepts_all_paired_evaluations():
    pairing = _native()
    from honeybadgermpc.poly_commit_log import HbPolyCommit
    from honeybadgermpc.polynomial import polynomials_over

    ZR = pairing.ZR
    polynomial = polynomials_over(ZR)
    phis = tuple(polynomial.random(2) for _ in range(4))
    phis_hat = tuple(polynomial.random(2) for _ in range(4))
    commitment = HbPolyCommit(degree_max=2)
    commitments = tuple(
        commitment.commit(phi, phi_hat)
        for phi, phi_hat in zip(phis, phis_hat)
    )
    proofs = commitment.double_batch_create_witness(phis, phis_hat, n=4)
    for party in range(4):
        point = ZR(party + 1)
        assert commitment.batch_verify_eval(
            commitments, point,
            tuple(phi(point) for phi in phis),
            tuple(phi(point) for phi in phis_hat),
            proofs[party], degree=2,
        )


def test_hbpolycommit_rejects_tampered_evaluation_and_commitment():
    pairing = _native()
    from honeybadgermpc.poly_commit_log import HbPolyCommit
    from honeybadgermpc.polynomial import polynomials_over

    ZR = pairing.ZR
    polynomial = polynomials_over(ZR)
    phis = tuple(polynomial.random(2) for _ in range(2))
    phis_hat = tuple(polynomial.random(2) for _ in range(2))
    commitment = HbPolyCommit(degree_max=2)
    commitments = tuple(
        commitment.commit(phi, phi_hat)
        for phi, phi_hat in zip(phis, phis_hat)
    )
    proof = commitment.double_batch_create_witness(phis, phis_hat, n=1)[0]
    evaluations = tuple(phi(ZR(1)) for phi in phis)
    evaluations_hat = tuple(phi(ZR(1)) for phi in phis_hat)
    tampered = (evaluations[0] + ZR(1),) + evaluations[1:]
    assert not commitment.batch_verify_eval(
        commitments, ZR(1), tampered, evaluations_hat, proof, degree=2
    )
    bad_commitments = (commitments[0] * commitment.gs[0],) + commitments[1:]
    assert not commitment.batch_verify_eval(
        bad_commitments, ZR(1), evaluations, evaluations_hat, proof, degree=2
    )


def test_cross_layer_zero_product_rejects_changed_relation():
    pairing = _native()
    from honeybadgermpc.poly_commit_log import HbPolyCommit

    ZR = pairing.ZR
    commitment = HbPolyCommit(degree_max=3)
    vector = [ZR(2), ZR(3), ZR(5), ZR(7)]
    relation = [ZR(3), ZR(-2), ZR(0), ZR(0)]
    generators = commitment.cl_gs[:4]
    committed = commitment.commit_vector(vector, generators)
    _, proof = commitment.prove_zero_inner_product(
        vector, relation, committed, generators
    )
    assert commitment.verify_zero_inner_product(
        committed, relation, proof, generators
    )
    changed = relation[:-1] + [ZR(1)]
    assert not commitment.verify_zero_inner_product(
        committed, changed, proof, generators
    )


def test_cross_layer_proof_is_bound_to_public_layer_commitments():
    pairing = _native()
    from dataclasses import replace
    from experiments.high_threshold import _paper_acss
    from honeybadgermpc.poly_commit_log import HbPolyCommit

    G1, ZR = pairing.G1, pairing.ZR
    acss = _paper_acss(
        4, 1, 2, G1.rand(), G1.rand(), G1, ZR,
        HbPolyCommit(degree_max=2),
    )
    state = acss.prepare_dealer_state(
        "cross-layer-binding",
        ((ZR.random(), ZR.random()), (ZR.random(), ZR.random())),
    )
    assert acss.verify_cross_layer_proofs(state.public)
    changed_commitments = (
        state.public.data_commitments[0] * acss.poly_commit.gs[0],
    ) + state.public.data_commitments[1:]
    tampered = replace(state.public, data_commitments=changed_commitments)
    assert not acss.verify_cross_layer_proofs(tampered)
