"""hbPolyCommit: hbACSS logarithmic commitment adapted for hbPopMole."""

from pypairing import G1, ZR

from honeybadgermpc.proof import BatchBulletproof


class HbPolyCommit:
    """Paired polynomial commitment with improved batched Bulletproof IPA."""

    def __init__(self, crs=None, degree_max=33):
        if crs is None:
            width = degree_max + 1
            self.gs = G1.hash_many(b"hbpolycommit-g-v1", width)
            self.hs = G1.hash_many(b"hbpolycommit-h-v1", width)
            self.recovery_gs = G1.hash_many(
                b"hbpolycommit-recovery-g-v1", width
            )
            self.recovery_hs = G1.hash_many(
                b"hbpolycommit-recovery-h-v1", width
            )
            self.u = G1.hash(b"hbpolycommit-u-v1")
        else:
            if len(crs) != 5:
                raise ValueError(
                    "hbPolyCommit CRS needs data/recovery gs, hs and u"
                )
            (self.gs, self.hs, self.recovery_gs,
             self.recovery_hs, self.u) = crs
        # Algorithm 1's C_cl is derived from public layer commitments. The two
        # layers need independent bases; repeating gs/hs would allow a dealer
        # to shift coefficients between the data and Q openings.
        self.cl_gs = (
            list(self.gs) + list(self.hs)
            + list(self.recovery_gs) + list(self.recovery_hs)
        )
        self.y_vecs = {}

    @staticmethod
    def _pad_coefficients(poly, length):
        if len(poly.coeffs) > length:
            raise ValueError("polynomial exceeds the requested proof degree")
        return list(poly.coeffs) + [ZR(0)] * (length - len(poly.coeffs))

    def _evaluation_vectors(self, degree, count):
        vectors = self.y_vecs.setdefault(degree, [])
        while len(vectors) < count:
            point = ZR(len(vectors) + 1)
            vectors.append([point ** exponent for exponent in range(degree + 1)])
        return vectors

    def _layer_generators(self, layer):
        if layer == "data":
            return self.gs, self.hs
        if layer == "recovery":
            return self.recovery_gs, self.recovery_hs
        raise ValueError("commitment layer must be data or recovery")

    def cross_layer_generators(self, length):
        if length > len(self.gs):
            raise ValueError("CRS is too short for the cross-layer relation")
        return (
            list(self.gs[:length]) + list(self.hs[:length])
            + list(self.recovery_gs[:length])
            + list(self.recovery_hs[:length])
        )

    def commit(self, phi, phi_hat, layer="data"):
        """Commit as ``<gs,coef(phi)> * <hs,coef(phi_hat)>``."""
        length = max(len(phi.coeffs), len(phi_hat.coeffs))
        gs, hs = self._layer_generators(layer)
        if length > len(gs):
            raise ValueError("CRS is too short for this polynomial degree")
        ordinary = self._pad_coefficients(phi, length)
        hatted = self._pad_coefficients(phi_hat, length)
        commitment = G1.identity()
        for index in range(length):
            commitment *= gs[index] ** ordinary[index]
            commitment *= hs[index] ** hatted[index]
        return commitment

    def double_batch_create_witness(self, phis, phis_hat, n=None, points=None,
                                    layer="data"):
        """Create the improved batch Bulletproof evaluation transcript."""
        if not phis or len(phis) != len(phis_hat):
            raise ValueError("paired polynomial batches have different sizes")
        degree = max(
            max(len(poly.coeffs) for poly in phis),
            max(len(poly.coeffs) for poly in phis_hat),
        ) - 1
        gs, hs = self._layer_generators(layer)
        if degree >= len(gs):
            raise ValueError("CRS is too short for the witness degree")
        if points is None:
            if n is None:
                n = 3 * degree + 1
            points = tuple(ZR(index + 1) for index in range(n))
        else:
            points = tuple(ZR(point) for point in points)
            if n is not None and n != len(points):
                raise ValueError("n does not match the evaluation point count")
            n = len(points)
        width = degree + 1
        coefficient_pairs = tuple(
            (self._pad_coefficients(phi, width),
             self._pad_coefficients(phi_hat, width))
            for phi, phi_hat in zip(phis, phis_hat)
        )
        commitments = tuple(
            self.commit(phi, phi_hat, layer=layer)
            for phi, phi_hat in zip(phis, phis_hat)
        )
        self._evaluation_vectors(degree, n)
        return BatchBulletproof.prove_evaluations(
            coefficient_pairs, commitments, points, degree,
            gs, hs, self.u,
        )

    def batch_verify_eval(self, commitments, point, evaluations,
                          hatted_evaluations, witness, degree=None,
                          layer="data"):
        if degree is not None and degree != witness.degree:
            return False
        gs, hs = self._layer_generators(layer)
        return BatchBulletproof.verify_evaluations(
            commitments, ZR(point), evaluations, hatted_evaluations, witness,
            gs, hs, self.u,
        )

    def preprocess_prover(self, level=8):
        self.u.preprocess(level)
        self._evaluation_vectors(len(self.gs) - 1, len(self.gs) - 1)

    def preprocess_verifier(self, level=8):
        self.u.preprocess(level)

    def commit_vector(self, vector, generators=None):
        generators = list(generators or (self.gs + self.hs))
        if len(vector) > len(generators):
            raise ValueError("CRS is too short for the relation vector")
        commitment = G1.identity()
        for generator, scalar in zip(generators, vector):
            commitment *= generator ** scalar
        return commitment

    def prove_zero_inner_product(self, vector, relation, commitment=None,
                                 generators=None):
        vector, relation = list(vector), list(relation)
        if len(vector) != len(relation):
            raise ValueError("cross-layer vectors have different dimensions")
        generators = list(generators or (self.gs + self.hs))[:len(vector)]
        commitment = commitment or self.commit_vector(vector, generators)
        proof = BatchBulletproof.prove_zero_product(
            vector, relation, commitment, generators, self.u
        )
        return commitment, proof

    def verify_zero_inner_product(self, commitment, relation, proof,
                                  generators=None):
        relation = list(relation)
        generators = list(generators or (self.gs + self.hs))[:len(relation)]
        return BatchBulletproof.verify_zero_product(
            commitment, relation, proof, generators, self.u
        )


# Compatibility for inherited hbACSS code. New paper code imports HbPolyCommit.
PolyCommitLog = HbPolyCommit

__all__ = ["HbPolyCommit", "PolyCommitLog"]
