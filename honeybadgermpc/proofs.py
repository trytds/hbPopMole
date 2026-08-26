from pypairing import (
    ZR,
    G1,
    hashg1s as hashg1list,
    hashfrs as hashzrlist,
    dotprod as inner_product,
    hashg1sbn as hashg1listbn,
)
from honeybadgermpc.betterpairing import hash_list_to_bytes
import pickle
import math
import hashlib

class MerkleTree:
    def __init__(self, leaves=None):
        if leaves is None:
            self.leaves = []
        else:
            assert type(leaves) in [list, tuple]
            self.leaves = leaves
        self.tree = None

    def build_tree(self):
        if len(self.leaves) == 0:
            self.tree = [b"", b""]
            return
        bottomrow = 2 ** math.ceil(math.log(len(self.leaves), 2))
        self.tree = [b""] * (2 * bottomrow)
        for i in range(len(self.leaves)):
            self.tree[bottomrow + i] = MerkleTree.hash(self.leaves[i])
        for i in range(bottomrow - 1, 0, -1):
            self.tree[i] = MerkleTree.hash(self.tree[i * 2] + self.tree[i * 2 + 1])

    def append(self, leaf):
        assert type(leaf) is bytes
        self.leaves.append(leaf)
        self.tree = None

    def append_many(self, leaves):
        assert type(leaves) in [list, tuple]
        for leaf in leaves:
            assert type(leaf) is bytes
        self.leaves += list(leaves)
        self.tree = None

    def get_root_hash(self):
        if self.tree is None:
            self.build_tree()
        return self.tree[1]

    def get_branch(self, index):
        if self.tree is None:
            self.build_tree()
        res = []
        t = index + (len(self.tree) >> 1)
        while t > 1:
            res.append(self.tree[t ^ 1])
            t //= 2
        return [res, index]

    @staticmethod
    def hash(item):
        assert type(item) is bytes
        return hashlib.sha256(item).digest()

    @staticmethod
    def verify_membership(leaf, branch, root_hash):
        mbranch, index = branch
        assert type(leaf) is bytes
        tmp = MerkleTree.hash(leaf)
        tindex = index
        for br in mbranch:
            if tindex % 2 == 1:
                tmp = MerkleTree.hash(br + tmp)
            else:
                tmp = MerkleTree.hash(tmp + br)
            tindex >>= 1
        return tmp == root_hash

def prove_inner_product_one_known(a_vec, b_vec, comm=None, crs=None):
    def recursive_proof(g_vec, a_vec, b_vec, u, n, P, transcript):
        if n == 1:
            return [[a_vec[0]]]
        proofstep = []
        if n % 2 == 1:
            na = a_vec[-1] * -1
            P *= g_vec[-1] ** na * u ** (na * b_vec[-1])
            proofstep.append(na)
        n_p = n // 2
        cl = ZR(0)
        cr = ZR(0)
        L = G1.identity()
        R = G1.identity()
        for i in range(n_p):
            cl += a_vec[:n_p][i] * b_vec[n_p:][i]
            cr += a_vec[n_p:][i] * b_vec[:n_p][i]
            L *= g_vec[n_p:][i] ** a_vec[:n_p][i]
            R *= g_vec[:n_p][i] ** a_vec[n_p:][i]
        L *= u ** cl
        R *= u ** cr
        transcript += pickle.dumps(hashg1list(g_vec + [u, P, L, R]))
        x = ZR.hash(transcript)
        xi = x ** -1
        g_vec_p, a_vec_p, b_vec_p = [], [], []
        for i in range(n_p):
            g_vec_p.append(g_vec[:n_p][i] ** xi * g_vec[n_p:][i] ** x)
            a_vec_p.append(a_vec[:n_p][i] * x + a_vec[n_p:][i] * xi)
            b_vec_p.append(b_vec[:n_p][i] * xi + b_vec[n_p:][i] * x)
        P_p = L ** (x * x) * P * R ** (xi * xi)
        proof = recursive_proof(g_vec_p, a_vec_p, b_vec_p, u, n_p, P_p, transcript)
        proofstep.append(L)
        proofstep.append(R)
        proof.append(proofstep)
        return proof

    n = len(a_vec)
    if crs is None:
        g_vec = G1.hash_many(b"honeybadgerg", n)
        u = G1.hash(b"honeybadgeru")
    else:
        [g_vec, u] = crs
        g_vec = g_vec[:n]
    if comm is not None:
        P = comm * G1.identity()
    else:
        comm = G1.identity()
        for i in range(n):
            comm *= g_vec[i] ** a_vec[i]
    iprod = ZR(0)
    for i in range(n):
        iprod += a_vec[i] * b_vec[i]
    P = comm * u ** iprod
    transcript = b""
    return [comm, iprod, [n] + recursive_proof(g_vec, a_vec, b_vec, u, n, P, transcript)]

def verify_inner_product_one_known(comm, iprod, b_vec, proof, crs=None):
    def recursive_verify(g_vec, b_vec, u, proof, n, P, transcript):
        if n == 1:
            a, b = proof[0][0], b_vec[0]
            return P == g_vec[0] ** a * u ** (a * b)
        if n % 2 == 1:
            [na, L, R] = proof[-1]
            P *= g_vec[-1] ** na * u ** (na * b_vec[-1])
        else:
            [L, R] = proof[-1]
        transcript += pickle.dumps(hashg1list(g_vec + [u, P, L, R]))
        x = ZR.hash(transcript)
        xi = x ** -1
        n_p = n // 2
        g_vec_p = []
        b_vec_p = []
        for i in range(n_p):
            g_vec_p.append(g_vec[:n_p][i] ** xi * g_vec[n_p:][i] ** x)
            b_vec_p.append(b_vec[:n_p][i] * xi + b_vec[n_p:][i] * x)
        P_p = L ** (x * x) * P * R ** (xi * xi)
        return recursive_verify(g_vec_p, b_vec_p, u, proof[:-1], n_p, P_p, transcript)

    n = proof[0]
    iproof = proof[1:]
    if crs is None:
        g_vec = G1.hash_many(b"honeybadgerg", n)
        u = G1.hash(b"honeybadgeru")
    else:
        [g_vec, u] = crs
        g_vec = g_vec[:n]
    P = comm * u ** iprod
    transcript = b""
    return recursive_verify(g_vec, b_vec, u, iproof, n, P, transcript)

def prove_double_batch_inner_product_one_known_but_differenter(a_vecs, b_vecs, comms=None, crs=None):
    def recursive_proofs(g_vec, a_vecs, b_vecs, u, n, P_vec, transcript):
        numverifiers = len(b_vecs)
        numpolys = len(a_vecs)
        _ = [g.preprocess(5) for g in g_vec]
        if n == 1:
            treeparts = [ [] for j in range(numverifiers) ]
            proofs = [ [ [[a_vecs[i][0]]] for i in range(numpolys)] for _ in range(numverifiers)]
            return [proofs, treeparts]
        proofsteps = [ [ [] for _ in range(numpolys)] for _ in range(numverifiers)]
        nas = None
        if n % 2 == 1:
            nas = [a_vecs[i][-1] * -1 for i in range(numpolys)]
            gtail = g_vec[-1]
            for i in range(numpolys):
                na = nas[i]
                gtail_na = gtail.pow(na)
                for j in range(numverifiers):
                    P_vec[j][i] *= gtail_na * u.pow(na * b_vecs[j][-1])
            proofsteps = [ [ [nas[i]] for i in range(numpolys)] for j in range(numverifiers)]
            
        n_p = n // 2
        Las = [G1.identity() for _ in range(len(a_vecs))]
        Ras = [G1.identity() for _ in range(len(a_vecs))]
        for j in range(len(a_vecs)):
            for i in range(n_p):
                Las[j] *= g_vec[n_p:][i].pow(a_vecs[j][:n_p][i])
                Ras[j] *= g_vec[:n_p][i].pow(a_vecs[j][n_p:][i])
        
        cl_vec = [ [ inner_product(a_vecs[i][:n_p], b_vecs[j][n_p:2*n_p]) for i in range(numpolys)] for j in range(numverifiers)]
        cr_vec = [ [ inner_product(a_vecs[i][n_p:2*n_p], b_vecs[j][:n_p]) for i in range(numpolys)] for j in range(numverifiers)]
        L_vec = [ [ Las[i] * (u.pow(cl_vec[j][i])) for i in range(numpolys)] for j in range(numverifiers)]
        R_vec = [ [ Ras[i] * (u.pow(cr_vec[j][i])) for i in range(numpolys)] for j in range(numverifiers)]
        
        tree = MerkleTree()
        if nas is None:
            zr_hashes = [hashzrlist(b_vecs[i]) for i in range(len(b_vecs))]
        else:
            zr_hashes = [hashzrlist(b_vecs[i] + nas) for i in range(len(b_vecs))]
        g1lists = [ [] for j in range(numverifiers) ]
        for j in range(numverifiers):
            _ = list(map(g1lists[j].extend, [P_vec[j], L_vec[j], R_vec[j]]))
        leaves = [pickle.dumps([zr_hashes[j], hashg1listbn(g1lists[j])]) for j in range(numverifiers)]
        tree.append_many(leaves)
        roothash = tree.get_root_hash()
        treesteps = [ [roothash, tree.get_branch(j)] for j in range(numverifiers)]
        transcript += pickle.dumps([hashg1list(g_vec), roothash])
        x = ZR.hash(transcript)
        xi = x ** -1
        
        g_vec_p, a_vecs_p = [], []
        b_vecs_p = [[] for _ in range(len(b_vecs))]
        for i in range(n_p):
            g_vec_p.append(g_vec[:n_p][i].pow(xi) * g_vec[n_p:][i].pow(x))
        for k in range(len(a_vecs)):
            a_vecs_p.append([])
            for i in range(n_p):
                a_vecs_p[k].append(a_vecs[k][:n_p][i] * x + a_vecs[k][n_p:][i] * xi)
        for j in range(len(b_vecs)):
            b_vecs_p[j] = [b_vecs[j][:n_p][i] * xi + b_vecs[j][n_p:][i] * x for i in range(n_p)]
            
        x2, xi2 = x * x, xi * xi
        Lax2Raxi2s = [Las[i].pow(x2) * Ras[i].pow(xi2) for i in range(len(a_vecs))]
        xil = [x2, xi2]
        _ = [ [P_vec[j][i].__imul__(Lax2Raxi2s[i] * u.pow(inner_product(xil, [cl_vec[j][i], cr_vec[j][i]]))) for i in range(numpolys)] for j in range(numverifiers)]
        
        proofs, treeparts = recursive_proofs(g_vec_p, a_vecs_p, b_vecs_p, u, n_p, P_vec, transcript)
        for j in range(len(proofs)):
            treeparts[j].append(treesteps[j])
        _ = [ [ proofs[j][i].append(proofsteps[j][i] + [L_vec[j][i]] + [R_vec[j][i]]) for i in range(numpolys)] for j in range(numverifiers)]
        return [proofs, treeparts]

    t = len(a_vecs[0])
    if crs is None:
        g_vec = G1.hash_many(b"honeybadgerg", t)
        u = G1.hash(b"honeybadgeru")
    else:
        [g_vec, u] = crs
        g_vec = g_vec[:t]
    if comms is None:
        comms = []
        for j in range(len(a_vecs)):
            comms.append(G1.identity())
            _ = [ comms[j].__imul__(g_vec[i].pow(a_vecs[j][i])) for i in range(t) ]

    numverifiers = len(b_vecs)
    numpolys = len(a_vecs)
    iprods = [ [ inner_product(a_vecs[i], b_vecs[j]) for i in range(numpolys)] for j in range(numverifiers)]
    P_vecs = [ [ comms[i] * u.pow(iprods[j][i]) for i in range(numpolys)] for j in range(numverifiers)]

    transcript = pickle.dumps(u)
    proofs, treeparts = recursive_proofs(g_vec, a_vecs, b_vecs, u, t, P_vecs, transcript)
    outproofs = [ [proofs[j], treeparts[j]] for j in range(numverifiers)]
    return [comms, iprods, outproofs]

def verify_double_batch_inner_product_one_known_but_differenter(comms, iprods, b_vec, proofs, treeparts, crs=None):
    def recursive_verify(g_vec, b_vec, u, proofs, treeparts, n, Ps, transcript):
        if n == 1:
            ret = True
            g_vec[0].preprocess(4)
            for i in range(len(proofs)):
                try:
                   a, b = proofs[i][0][0], b_vec[0]
                except ValueError:
                    return False
                ret &= Ps[i] == g_vec[0].pow(a) * u.pow(a * b)
            return ret
        Ls, Rs = [], []
        nas = None
        if n % 2 == 1:
            nas = []
            g_vec[-1].preprocess(4)
            for i in range(len(proofs)):
                try:
                    [na, L, R] = proofs[i][-1]
                except ValueError:
                    return False
                Ps[i] *= g_vec[-1].pow(na) * u.pow(na * b_vec[-1])
                Ls.append(L)
                Rs.append(R)
                nas.append(na)
        else:
            for i in range(len(proofs)):
                try:
                    [L, R] = proofs[i][-1]
                except ValueError:
                    return False
                Ls.append(L)
                Rs.append(R)
        try:
            roothash, branch = treeparts[-1]
        except ValueError:
            return False
        g1list = []
        _ = list(map(g1list.extend, [Ps, Ls, Rs]))
        if nas is None:
            leaf = pickle.dumps([hashzrlist(b_vec), hashg1listbn(g1list)])
        else:
            leaf = pickle.dumps([hashzrlist(b_vec + nas), hashg1listbn(g1list)])
        if not MerkleTree.verify_membership(leaf, branch, roothash):
            return False
        transcript += pickle.dumps([hashg1listbn(g_vec), roothash])
        x = ZR.hash(transcript)
        xi = x ** -1
        x2 = x*x
        xi2 = xi*xi
        n_p = n // 2
        g_vec_p = [g_vec[:n_p][i].pow(xi) * g_vec[n_p:][i].pow(x) for i in range(n_p)]
        b_vec_p = [b_vec[:n_p][i] * xi + b_vec[n_p:][i] * x for i in range(n_p)]
        Ps_p = [ Ls[i].pow(x2) * Ps[i] * Rs[i].pow(xi2) for i in range(len(proofs))]
        proofs_p = [proofs[i][:-1] for i in range(len(proofs))]
        treeparts_p = treeparts[:-1]
        return recursive_verify(g_vec_p, b_vec_p, u, proofs_p, treeparts_p, n_p, Ps_p, transcript)

    n = len(b_vec)
    iproofs = []
    for i in range(len(proofs)):
        iproofs.append(proofs[i][1:])
    if crs is None:
        g_vec = G1.hash_many(b"honeybadgerg", n)
        u = G1.hash(b"honeybadgeru")
    else:
        [g_vec, u] = crs
        g_vec = g_vec[:n]
    Ps = [comms[i] * u.pow(iprods[i]) for i in range(len(comms))]
    transcript = pickle.dumps(u)
    return recursive_verify(g_vec, b_vec, u, proofs, treeparts, n, Ps, transcript)