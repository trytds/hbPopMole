import asyncio
from collections import defaultdict
from pypairing import ZR as pZR
from honeybadgermpc.polynomial import polynomials_over
from honeybadgermpc.symmetric_crypto import SymmetricCrypto
from honeybadgermpc.broadcast.reliablebroadcast import reliablebroadcast
from honeybadgermpc.utils.misc import wrap_send, subscribe_recv
from honeybadgermpc.broadcast.optqrbc import optqrbc
from honeybadgermpc.utils.misc import print_exception_callback
from honeybadgermpc.serializer import serialize as dumps, deserialize as loads

import logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.ERROR)

# Uncomment this when you want logs from this file.
logger.setLevel(logging.DEBUG)


class HbAVSSMessageType:
    OK = 1
    IMPLICATE = 2
    RECOVERY = 4
    RECOVERY1 = 5
    RECOVERY2 = 6
    KDIBROADCAST = 7

class HbPopMoleACSS:
    """Batched Pedersen ACSS with independent fault and sharing thresholds.

    ``t`` is the Byzantine/recovery threshold.  ``degree`` is the degree of
    the data sharing polynomial and therefore controls reconstruction.  They
    used to be conflated here, which silently reduced the high-threshold
    construction to ordinary degree-t ACSS.
    """

    def __init__(self, public_keys, private_key, g, h, receiver_ids, t, my_id,
                 G1, ZR, send, recv, pc, degree=None):
        self.public_keys, self.private_key = public_keys, private_key
        self.t, self.degree, self.my_id = t, t if degree is None else degree, my_id
        self.g, self.h = g, h
        self.receiver_ids = receiver_ids
        self.n = len(receiver_ids)
        if not 0 <= self.t < self.n / 3:
            raise ValueError("ACSS requires 0 <= t < n/3")
        if not self.t <= self.degree < self.n - self.t:
            raise ValueError("sharing degree must satisfy t <= degree < n - t")
        self.poly_commit = pc

        self.benchmark_logger = logging.LoggerAdapter(
            logging.getLogger("benchmark_logger"), {"node_id": self.my_id}
        )

        self.subscribe_recv_task, self.subscribe_recv = subscribe_recv(recv)

        def _send(tag):
            return wrap_send(tag, send)

        self.get_send = _send

        self.acss_status = defaultdict(lambda: True)
        self.field = ZR
        self.poly = polynomials_over(self.field)
        self.poly.clear_cache()
        self.output_queue = asyncio.Queue()
        self.tagvars = {}
        self.tasks = []

    def __enter__(self):
        return self

    def kill(self):
        self.subscribe_recv_task.cancel()
        for task in self.tasks:
            task.cancel()
        for key in self.tagvars:
            for task in self.tagvars[key]['tasks']:
                task.cancel()

    async def _handle_implication(self, tag, j, j_sk):
        commitments = self.tagvars[tag]['commitments']
        if self.public_keys[j] != pow(self.g, j_sk):
            return False
        
        implicate_msg = None # FIXME: IMPORTANT!!
        j_shared_key = pow(self.tagvars[tag]['ephemeral_public_key'], j_sk)

        try:
            decrypted = SymmetricCrypto.decrypt(str(j_shared_key).encode(), implicate_msg)
            #  解密后，除了原有的 j_shares 和 j_witnesses，还需要解包出盲化多项式的份额 j_shares_hat
            j_shares, j_shares_hat, j_witnesses = loads(decrypted)
        except Exception as e:
            logger.warn("Implicate confirmed, bad encryption:", e)
            return True
            
        #  验证时，将 j_shares_hat 一并传入 batch_verify_eval 接口
        return not self.poly_commit.batch_verify_eval(
            commitments, j + 1, j_shares, j_shares_hat, j_witnesses,
            self.degree
        )

    def _init_recovery_vars(self, tag):
        self.kdi_broadcast_sent = False
        self.saved_shares = [None] * self.n
        #  增加一个数组用于保存恢复过程中收集到的盲化多项式份额 shares_hat
        self.saved_shares_hat = [None] * self.n
        self.saved_shared_actual_length = 0
        self.interpolated = False

    async def _handle_share_recovery(self, tag, sender=None, avss_msg=[""]):
        send, recv, multicast = self.tagvars[tag]['io']
        if not self.tagvars[tag]['in_share_recovery']:
            return
        if self.tagvars[tag]['all_shares_valid'] and not self.kdi_broadcast_sent:
            logger.debug("[%d] sent_kdi_broadcast", self.my_id)
            kdi = self.tagvars[tag]['shared_key']
            multicast((HbAVSSMessageType.KDIBROADCAST, kdi))
            self.kdi_broadcast_sent = True
        if self.tagvars[tag]['all_shares_valid']:
            return

        if avss_msg[0] == HbAVSSMessageType.KDIBROADCAST:
            logger.debug("[%d] received_kdi_broadcast from sender %d", self.my_id, sender)
            
            retrieved_msg = None # FIXME: IMPORTANT!! read the message from rbc output
            try:
                decrypted = SymmetricCrypto.decrypt(str(avss_msg[1]).encode(), retrieved_msg)
                #  同样地，在恢复阶段解密时，需要解包出 j_shares_hat
                j_shares, j_shares_hat, j_witnesses = loads(decrypted)
            except Exception as e:
                logger.debug("Implicate confirmed, bad encryption:", e)
                return
                
            commitments = self.tagvars[tag]['commitments']
            #  验证恢复的份额时，传入 j_shares_hat
            if self.poly_commit.batch_verify_eval(
                commitments, sender + 1, j_shares, j_shares_hat,
                j_witnesses, self.degree
            ):
                if not self.saved_shares[sender]:
                    self.saved_shared_actual_length += 1
                    self.saved_shares[sender] = j_shares
                    # 验证通过后，将盲化多项式的份额也保存下来，用于后续插值
                    self.saved_shares_hat[sender] = j_shares_hat

        # This implementation currently recovers the committed degree-d data
        # layer directly.  It must therefore collect d+1 evaluations; using
        # t+1 here was incorrect for d>t.  The paper's packed degree-t recovery
        # layer can later replace this fallback without changing the API.
        if self.saved_shared_actual_length >= self.degree + 1 and not self.interpolated:
            logger.debug("[%d] interpolating", self.my_id)
            shares = []
            #  准备插值恢复盲化多项式的份额
            shares_hat = []
            secret_count = len(self.tagvars[tag]['commitments'])
            for i in range(secret_count):
                phi_coords = [(j + 1, self.saved_shares[j][i]) for j in range(self.n) if self.saved_shares[j] is not None]
                #  提取用于插值 shares_hat 的坐标点
                phi_hat_coords = [(j + 1, self.saved_shares_hat[j][i]) for j in range(self.n) if self.saved_shares_hat[j] is not None]
                shares.append(self.poly.interpolate_at(phi_coords, self.my_id + 1))
                #  执行插值，恢复出丢失的 shares_hat
                shares_hat.append(self.poly.interpolate_at(phi_hat_coords, self.my_id + 1))
            self.tagvars[tag]['all_shares_valid'] = True
            self.tagvars[tag]['shares'] = shares
            #  将恢复好的 shares_hat 存入 tagvars 中
            self.tagvars[tag]['shares_hat'] = shares_hat
            self.tagvars[tag]['in_share_recovery'] = False
            self.interpolated = True
            multicast((HbAVSSMessageType.OK, ""))
    
    def decode_proposal(self, proposal):
        dispersal_msgs, commits, ephkey = loads(proposal)
        dispersal_msg = dispersal_msgs[self.receiver_ids.index(self.my_id)]
        return (dispersal_msg, commits, ephkey)

    def verify_proposal(self, dealer_id, dispersal_msg, commits, ephkey):
        shared_key = pow(ephkey, self.private_key)
        logger.debug("[%d] Decrypting Proposal", self.my_id)

        try:
            sharesb = SymmetricCrypto.decrypt(str(shared_key).encode(), dispersal_msg)
            logger.debug("[%d] Decrypted", self.my_id)
        except ValueError as e:
            logger.warn(f"Implicate due to failure in decrypting: {e}")
            self.acss_status[dealer_id] = False
            return False
            
        logger.debug("[%d] unpacking", self.my_id)
        # 从解密的数据中解包出 shares_hat
        shares, shares_hat, witnesses = loads(sharesb)
        logger.debug("[%d] calling bve", self.my_id)

        # 调用改造后的 batch_verify_eval，传入 shares_hat 进行验证
        if self.poly_commit.batch_verify_eval(
            commits, self.my_id + 1, shares, shares_hat, witnesses
        ): 
            self.acss_status[dealer_id] = True
            logger.debug("[%d] Accepted Dealer's proposal", self.my_id)
            return True
        
        self.acss_status[dealer_id] = False
        print("failed verification!")
        return False

    async def _process_avss_msg(self, avss_id, dealer_id, rbc_msg):
        tag = f"{dealer_id}-{avss_id}-B-AVSS"
        send, recv = self.get_send(tag), self.subscribe_recv(tag)
        self._init_recovery_vars(tag)

        def multicast(msg):
            for id in self.receiver_ids:
                send(id, msg)

        self.tagvars[tag]['io'] = [send, recv, multicast]
        self.tagvars[tag]['in_share_recovery'] = False
        dispersal_msg, commits, ephkey = self.decode_proposal(rbc_msg)
        
        ok_set = set()
        implicate_set = set()
        output = False

        self.tagvars[tag]['all_shares_valid'] = self._handle_dealer_msgs(tag, dispersal_msg, (commits, ephkey), dealer_id)

        if self.tagvars[tag]['all_shares_valid']:
            #  验证全部通过后，将 shares 和 shares_hat 一起放入输出队列
            self.output_queue.put_nowait((dealer_id, avss_id, self.tagvars[tag]['shares'], self.tagvars[tag]['shares_hat']))
            output = True
            logger.debug("[%d] Output", self.my_id)
            multicast((HbAVSSMessageType.OK, ""))
        else:
            multicast((HbAVSSMessageType.IMPLICATE, self.private_key))
            implicate_sent = True
            logger.debug("Implicate Sent [%d]", dealer_id)
            self.tagvars[tag]['in_share_recovery'] = True

        while True:
            sender, avss_msg = await recv()

            if avss_msg[0] == HbAVSSMessageType.IMPLICATE and not self.tagvars[tag]['in_share_recovery']:
                if sender not in implicate_set:
                    implicate_set.add(sender)
                    logger.debug("Handling Implicate Message [%d]", dealer_id)
                    if await self._handle_implication(tag, sender, avss_msg[1]):
                        logger.debug("Handle implication called [%d]", dealer_id)
                        self.tagvars[tag]['in_share_recovery'] = True
                        await self._handle_share_recovery(tag)
                        logger.debug("[%d] after implication", self.my_id)

            if avss_msg[0] in [HbAVSSMessageType.KDIBROADCAST, HbAVSSMessageType.RECOVERY1, HbAVSSMessageType.RECOVERY2]:
                await self._handle_share_recovery(tag, sender, avss_msg)
                
            if avss_msg[0] == HbAVSSMessageType.OK and sender not in ok_set:
                ok_set.add(sender)

            # Do not wait for Byzantine or indefinitely delayed parties.
            if (len(ok_set) >= self.n - self.t) and output:
                logger.debug("[%d] exit", self.my_id)
                break

    def _get_dealer_msg(self, values):
        logger.debug("[%d] generating dealer message", self.my_id)
        secret_count = len(values[0])
        phi = [None] * secret_count
        #  初始化盲化多项式数组 phi_hat
        phi_hat = [None] * secret_count
        commitments = [None] * secret_count
        # 为每个多项式生成一个外层盲化因子 zeta
        zetas = [self.field.random() for _ in range(secret_count)]
        
        for k in range(secret_count):
            phi[k] = self.poly.random(self.degree, values[0][k])
            # values[1] 存放的是盲化多项式的常数项，使用它生成盲化多项式 phi_hat
            phi_hat[k] = self.poly.random(self.degree, values[1][k])
            #  调用改造后的 commit 接口，传入 phi, phi_hat 和 zeta
            commitments[k] = self.poly_commit.commit(phi[k], phi_hat[k])

        ephemeral_secret_key = self.field.random()
        ephemeral_public_key = pow(self.g, ephemeral_secret_key)
        dispersal_msg_list = []
        
        rids_plus_1 = [id + 1 for id in self.receiver_ids]
        # 调用改造后的 double_batch_create_witness 接口，需传入 phi_hat 和 zetas
        witnesses = self.poly_commit.double_batch_create_witness(
            phi, phi_hat, n=max(rids_plus_1)
        )
        
        for i, receiver in enumerate(self.receiver_ids):
            shared_key = self.public_keys[receiver].pow(ephemeral_secret_key)
            phis_i = [phi[k](receiver + 1) for k in range(secret_count)]
            #  计算盲化多项式在各个 receiver 节点上的求值结果 phis_hat_i
            phis_hat_i = [phi_hat[k](receiver + 1) for k in range(secret_count)]
            
            #  将 phis_i, phis_hat_i 和 witnesses 一起打包加密
            z = dumps((phis_i, phis_hat_i, witnesses[receiver]))
            zz = SymmetricCrypto.encrypt(str(shared_key).encode(), z)
            dispersal_msg_list.append(zz)
            
        logger.debug("[%d] generating dealer message done", self.my_id)
        return dumps((dispersal_msg_list, commitments, ephemeral_public_key))
    
    def _handle_dealer_msgs(self, tag, dispersal_msg, rbc_msg, dealer_id):
        commitments, ephemeral_public_key = rbc_msg
        
        shared_key = pow(ephemeral_public_key, self.private_key)
        self.tagvars[tag]['shared_key'] = shared_key
        self.tagvars[tag]['commitments'] = commitments
        self.tagvars[tag]['ephemeral_public_key'] = ephemeral_public_key
        
        try:
            sharesb = SymmetricCrypto.decrypt(str(shared_key).encode(), dispersal_msg)
        except ValueError as e:
            logger.warn(f"Implicate due to failure in decrypting: {e}")
            return False
        
        if self.acss_status[dealer_id]: 
            # 解密后解包出 shares_hat，并将其存入 tagvars 中供后续使用
            shares, shares_hat, witnesses = loads(sharesb)
            self.tagvars[tag]['shares'] = shares
            self.tagvars[tag]['shares_hat'] = shares_hat
            self.tagvars[tag]['witnesses'] = witnesses
            return True
        return False

    async def avss(self, avss_id, values=None, dealer_id=None):
        if values is not None:
            if dealer_id is None:
                dealer_id = self.my_id
            assert dealer_id == self.my_id, "Only dealer can share values."
        elif dealer_id is not None:
            assert dealer_id != self.my_id, "You're gonna need some shares, dealer"
        assert type(avss_id) is int, "avss_id should be an int"

        rbctag = f"{dealer_id}-{avss_id}-B-RBC"
        acsstag = f"{dealer_id}-{avss_id}-B-AVSS"

        self.tagvars[acsstag] = {}
        self.tagvars[acsstag]['tasks'] = []

        broadcast_msg = None
        if self.my_id == dealer_id:
            broadcast_msg = self._get_dealer_msg(values)

        send, recv = self.get_send(rbctag), self.subscribe_recv(rbctag)
        logger.debug("[%d] Starting reliable broadcast", self.my_id)

        async def predicate(_m):
            dispersal_msg, commits, ephkey = self.decode_proposal(_m)
            return self.verify_proposal(dealer_id, dispersal_msg, commits, ephkey)

        output = asyncio.Queue()
        rbc_task = asyncio.create_task(
            optqrbc(
                rbctag,
                self.my_id,
                self.receiver_ids,
                self.t,
                dealer_id,
                predicate,
                broadcast_msg,
                output.put_nowait,
                send,
                recv,
            )
        )
        rbc_task.add_done_callback(print_exception_callback)
        rbc_msg = await output.get()

        await self._process_avss_msg(avss_id, dealer_id, rbc_msg)
        
        for task in self.tagvars[acsstag]['tasks']:
            task.cancel()
        self.tagvars[acsstag] = {}
        del self.tagvars[acsstag]


# Backward compatibility for experiments written before the paper names were
# finalized.  Public code should import HbPopMoleACSS from hbpopmole_acss.
Hbacss0 = HbPopMoleACSS




