from pytest import mark
from pypairing import ZR
from honeybadgermpc.polynomial import polynomials_over
from honeybadgermpc.poly_commit_log import HbPolyCommit
import cProfile

long_param_list_t = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 
    11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 
    21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 
    31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 
    41, 42]

@mark.parametrize("t", long_param_list_t)
def test_benchmark_batch_verify(benchmark, t):
    pc = HbPolyCommit(degree_max=t)
    pc.preprocess_verifier(16)
    phis = []
    r_polys = []
    cs = []
    
    for _ in range(6 *(t + 1)):
        phi_curr = polynomials_over(ZR).random(t)
        r_poly_curr = polynomials_over(ZR).random(t)
        phis.append(phi_curr)
        r_polys.append(r_poly_curr)
        c_curr = pc.commit(phi_curr, r_poly_curr)
        cs.append(c_curr)
        
    witnesses = pc.double_batch_create_witness(phis, r_polys)

    i = 4
    phis_at_4 = []
    r_polys_at_4 = []
    for j in range(len(phis)):
        phis_at_4.append(phis[j](i))
        r_polys_at_4.append(r_polys[j](i))
        
    benchmark(pc.batch_verify_eval, cs, i, phis_at_4, r_polys_at_4, witnesses[i - 1])

@mark.parametrize("t", long_param_list_t)
def test_benchmark_batch_creation(benchmark, t):
    pc = HbPolyCommit(degree_max=t)
    pc.preprocess_prover(16)
    phis = []
    r_polys = []
    for _ in range(6 * (t + 1)):
        phis.append(polynomials_over(ZR).random(t))
        r_polys.append(polynomials_over(ZR).random(t))
    benchmark(pc.double_batch_create_witness, phis, r_polys)

if __name__ == "__main__":
    t = 20
    pc = HbPolyCommit(degree_max=t)
    pc.preprocess_prover()
    phis = []
    r_polys = []
    cs = []
    for _ in range(6 * (t + 1)):
        phi_curr = polynomials_over(ZR).random(t)
        r_poly_curr = polynomials_over(ZR).random(t)
        phis.append(phi_curr)
        r_polys.append(r_poly_curr)
        c_curr = pc.commit(phi_curr, r_poly_curr)
        cs.append(c_curr)
        
    witnesses = pc.double_batch_create_witness(phis, r_polys)
    
    i = 4
    phis_at_4 = []
    r_polys_at_4 = []
    for j in range(len(phis)):
        phis_at_4.append(phis[j](i))
        r_polys_at_4.append(r_polys[j](i))
        
    assert pc.batch_verify_eval(cs, i, phis_at_4, r_polys_at_4, witnesses[i - 1])
    print("Test passed successfully!")
