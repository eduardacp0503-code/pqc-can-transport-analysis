#!/usr/bin/env python3
"""Sensitivity checks and extensions of the transport analysis (release v1.2).
Does NOT modify can_pqc_model.py, can_rta_sim.py or can_hcrl_sim.py (release v1.1); it imports
their frame model and generators.

Parts (each writes one key of results_jcs.json):
  jitter    : response-time bound with release jitter J (0, 0.5, 1 ms) and an error term E (n_err
              error frames of 31 bit times at the arbitration rate plus the retransmission of the
              largest frame of priority >= i), for the 45 synthetic scenarios of the background-
              traffic table; plus a jittered simulation (release of every instance delayed by
              U(0, J)) to check that the bound with J still holds.
  seeds     : the 45 scenarios with 20 independently generated message sets (seeds 1..20).
  classic   : same scenarios with a classical artifact instead of the 800 B ML-KEM-512 key:
              ECDH P-256 ephemeral key (64 B) and an ECDSA-signed ephemeral key (128 B).
  modern    : a second synthetic profile: payloads {8,16,32,64} B, periods {1,2,5,10,20,50,100}
              ms, D = T/2 for T <= 5 ms and D = T otherwise, deadline-monotonic priorities; achieved
              load within [target, target + 0.05]; only sets that meet every deadline without any
              exchange are kept (first 20 feasible seeds; counts in modern_feasibility). On CAN XL the
              800 B key is also sent fragmented into 64 B and 256 B frames.
  isotp     : bus time of ML-KEM-512 pk/ct, FN-DSA-512 and ML-DSA-44 signatures sent with
              ISO 15765-2 over CAN FD (64 B frames): FF (2 B PCI, 62 B data), CF (1 B PCI,
              63 B data), one FC frame (DLC 8) from the receiver, STmin 0/1/5 ms, block size 0.
  handshake : analytical composition of an ML-KEM-512 + ML-DSA-44 handshake in which both nodes sign
              (3 messages): idle-bus time from the frame model plus computation times reported
              for an AURIX TC397 (constants COMP below, with their sources).
  frame_rule: largest CAN XL payload admissible below all control messages, C_XL(n) <= min_i S_i
              with S_i = D_i - R_i* + B_i*, for both synthetic profiles (64 B bulk frame),
              data-phase rates 2/5/10 Mbit/s and loads 30/50/70 %.
  rule_check: agreement between the frame-size rule and the bound (cases where the rule predicts a
              miss iff the admissible payload is below the frame size); 'admissible' counts the cases
              whose frame respects the rule, and 'admissible_miss' those of them with a miss.
  handshake_load: completion bound of the three handshake messages queued below all control messages
              (profile 1, 20 sets, 30/50/70 % load), summed, against the computation of the handshake.
  rate      : the whole exchange as one sporadic artifact of period T_a at high/mid/low priority:
              misses with one exchange per busy period, and the smallest T_a (grid 5 ms..10 s) from
              which the misses no longer depend on T_a.
  hcrl      : release jitter of each identifier estimated from the HCRL trace (largest deviation
              of the releases from a strictly periodic pattern within 1 s windows), and the
              artifact bound recomputed with it for all 12 trace scenarios; miss_base_* give the
              misses of the bound without the artifact, with zero and with the estimated jitter.
Usage: python3 can_jcs_ext.py [--trace normal_run_data.txt] [--out results_jcs.json] [--quick]
"""
import math, heapq, random, json, argparse
from multiprocessing import Pool
import can_rta_sim as R

TAU = 1/R.TAU_NOM            # arbitration bit time
ERRBITS = 31                 # error-frame overhead in bit times (Tindell et al.)


# ---------------------------------------------------------------- RTA with J, D and errors
def build_items(msgs, art, prio_pos):
    """art: one artifact dict, a list of them (all at prio_pos, in order), or None. An artifact may
    carry 'Cs', the list of its frame times (exact sizes); otherwise every frame costs 'Cf'."""
    arts = art if isinstance(art, list) else ([art] if art else [])
    items = []
    for i, m in enumerate(msgs):
        if i == prio_pos: items += [("ART", a) for a in arts]
        items.append(("M", dict(m, idx=i)))
    if prio_pos >= len(msgs): items += [("ART", a) for a in arts]
    return items


def _tot(h):   # total transmission time of one instance of an artifact
    return sum(h["Cs"]) if "Cs" in h else h["N"]*h["Cf"]


def rta_j(msgs, art, prio_pos, n_err=0):
    """Busy-period RTA (Davis et al. 2007) with release jitter J (key 'J', default 0) and an
    error term E = n_err * (31 tau + max C of priority >= i). With J = 0 and n_err = 0 it equals
    can_rta_sim.rta()."""
    items = build_items(msgs, art, prio_pos)
    cost = lambda k, h: _tot(h) if k == "ART" else h["C"]
    res = {}
    for pos, (kind, it) in enumerate(items):
        hp = items[:pos]
        B = 0.0
        for k2, h in items[pos+1:]:
            B = max(B, h["Cf"] if k2 == "ART" else h["C"])
        own = it["Cf"] if kind == "ART" else it["C"]
        cmax = max([own] + [h["Cf"] if k2 == "ART" else h["C"] for k2, h in hp])
        E = n_err*(ERRBITS*TAU + cmax)

        def interf(w):                       # same float association as can_rta_sim.rta
            s = 0.0
            for k2, h in hp:
                if k2 == "ART": s += math.ceil((w + h.get("J", 0.0) + TAU)/h["T"]) * _tot(h)
                else: s += math.ceil((w + h.get("J", 0.0) + TAU)/h["T"]) * h["C"]
            return s
        if kind == "M":
            C, T, J = it["C"], it["T"], it.get("J", 0.0)
            t = B + C + E
            for _ in range(100000):
                tn = B + E + sum(math.ceil((t + h.get("J", 0.0))/h["T"])*cost(k2, h) for k2, h in hp) \
                     + math.ceil((t + J)/T)*C
                if abs(tn - t) < 1e-12: break
                t = tn
                if t > 10.0: break                       # unschedulable: busy period does not end
            Q = math.ceil((t + J)/T)
            Rm = 0.0
            for q in range(Q):
                w = B + q*C
                for _ in range(100000):
                    wn = B + q*C + interf(w) + E
                    if abs(wn - w) < 1e-12: break
                    w = wn
                    if w > 10.0: break
                Rm = max(Rm, J + w + C - q*T)
            res[it["idx"]] = Rm
        else:
            Clast = it["Cs"][-1] if "Cs" in it else it["Cf"]
            pre = _tot(it) - Clast
            w = B + pre
            for _ in range(100000):
                wn = B + pre + interf(w) + E
                if abs(wn - w) < 1e-12: break
                w = wn
                if w > 10.0: break
            res["ART"] = max(res.get("ART", 0.0), it.get("J", 0.0) + w + Clast)
    return res


def simulate_j(msgs, art, prio_pos, horizon, seed):
    """Random-phase DES (as can_rta_sim.simulate) with each release delayed by U(0, J)."""
    rng = random.Random(seed)
    items = build_items(msgs, art, prio_pos)
    arr, seq = [], 0
    for pos, (kind, it) in enumerate(items):
        T = it["T"]; J = it.get("J", 0.0)
        off = rng.uniform(0, T); k = 0
        while off + k*T < horizon:
            q = off + k*T                                 # nominal release (response measured from it)
            r = q + rng.uniform(0, J)
            for f in range(it["N"] if kind == "ART" else 1):
                arr.append((r, pos, seq, f, q)); seq += 1
            k += 1
    arr.sort()
    t, heap, ai = 0.0, [], 0
    maxR, art_done = {}, []
    while ai < len(arr) or heap:
        while ai < len(arr) and arr[ai][0] <= t:
            r, pos, sq, f, q = arr[ai]; heapq.heappush(heap, (pos, sq, r, f, q)); ai += 1
        if not heap:
            t = arr[ai][0]; continue
        pos, sq, r, f, q = heapq.heappop(heap)
        kind, it = items[pos]
        t += (it["Cs"][f] if "Cs" in it else it["Cf"]) if kind == "ART" else it["C"]
        if kind == "M": maxR[it["idx"]] = max(maxR.get(it["idx"], 0.0), t - q)
        elif f == it["N"] - 1: art_done.append(t - q)
    return maxR, art_done


# ---------------------------------------------------------------- scenario helpers
CONFIGS = [("FD", 2e6, 64)] + [("XL", r, b) for r in (2e6, 10e6) for b in (64, 2048)]


def artifact(kind, rdat, size):
    if kind == "FD":
        return dict(T=1.0, N=math.ceil(size/64), Cf=R.ctime("FD", 64, rdat))
    return dict(T=1.0, N=math.ceil(size/2048), Cf=R.ctime("XL", min(size, 2048), rdat))


def misses(bound, msgs):
    return sum(1 for k in range(len(msgs)) if bound[k] > msgs[k].get("D", msgs[k]["T"]) + 1e-12)


def position(nb, name):
    return {"high": 0, "mid": nb//2, "low": nb}[name]


def make_modern(kind, rdat, target_load, seed, bulk_n, tol=0.05, tries=200):
    """Second profile. A draw that would push the load above target + tol is rejected and
    redrawn (up to `tries` times), so the achieved load lies in [target, target + tol]."""
    rng = random.Random(seed)
    cb = R.ctime(kind, bulk_n, rdat)
    msgs, load = [], cb/0.1
    while load < target_load:
        for _ in range(tries):
            T = rng.choice([0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1])
            n = rng.choice([8, 16, 32, 64])
            C = R.ctime(kind, n, rdat)
            if load + C/T <= target_load + tol:
                break
        else:
            return None, load
        msgs.append(dict(T=T, C=C, n=n, D=T/2 if T <= 0.005 else T)); load += C/T
    msgs.sort(key=lambda m: m["D"])
    return msgs + [dict(T=0.1, C=cb, n=bulk_n)], load


def feasible_modern_seeds(kind, rdat, bulk, load, want=20, max_seed=2000):
    """Seeds whose message set meets every deadline WITHOUT any key exchange."""
    ok, tried = [], 0
    for sd in range(1, max_seed + 1):
        tried += 1
        msgs, _ = make_modern(kind, rdat, load, sd, bulk)
        if msgs is None:
            continue
        if misses(rta_j(msgs, None, len(msgs) - 1), msgs) == 0:
            ok.append(sd)
            if len(ok) == want:
                break
    return ok, tried


def artifact_frag(kind, rdat, size, frag):
    """Artifact split into frames of `frag` bytes (CAN XL with a capped frame size)."""
    return dict(T=1.0, N=math.ceil(size/frag), Cf=R.ctime(kind, frag, rdat))


def job_modern(args):
    kind, rdat, bulk, load, posn, seed, size, frag = args
    msgs, real = make_modern(kind, rdat, load, seed, bulk)
    art = artifact_frag(kind, rdat, size, frag) if frag else artifact(kind, rdat, size)
    pos = position(len(msgs) - 1, posn)
    b = rta_j(msgs, art, pos)
    return dict(kind=kind, rdat=rdat, bulk=bulk, load=load, pos=posn, seed=seed, gen="modern2",
                art_bytes=size, frag=frag, n_msgs=len(msgs), real_load=round(real, 3),
                bound_art_ms=b["ART"]*1e3, miss=misses(b, msgs))


def max_frame(msgs, kind, rdat):
    """Rule of the paper: largest payload n (B) of a frame queued below every message of the set
    such that C(n) <= min_i S_i, with S_i = D_i - R_i* + B_i* (R_i* computed with the set's own
    short lower-priority frames as blocking). Returns (n_max, min slack in ms)."""
    Rb = rta_j(msgs, None, len(msgs))
    S = []
    for i, m in enumerate(msgs):
        B = max([h["C"] for h in msgs[i+1:]] + [0.0])
        S.append(m.get("D", m["T"]) - Rb[i] + B)
    smin = min(S)
    nmax = 0
    for n in range(1, 2049):
        if R.ctime(kind, n, rdat) <= smin + 1e-12: nmax = n
        else: break
    return nmax, smin*1e3


def frame_rule_part(seeds=range(1, 21)):
    """Largest admissible CAN XL frame (rule above) for both synthetic profiles, 64 B bulk frame,
    data-phase rates 2, 5 and 10 Mbit/s, loads 30/50/70 %. Profile 1: the sets of the background
    table (seeds 1..20); profile 2: the feasible sets of the modern profile."""
    out = {}
    for rdat in (2e6, 5e6, 10e6):
        for load in (0.3, 0.5, 0.7):
            p1 = [max_frame(R.make_bg("XL", rdat, load, s, 64)[0], "XL", rdat) for s in seeds]
            ok, _ = feasible_modern_seeds("XL", rdat, 64, load, want=len(list(seeds)))
            p2 = [max_frame(make_modern("XL", rdat, load, s, 64)[0], "XL", rdat) for s in ok]
            out[f"XL{int(rdat/1e6)}/{load}"] = dict(
                profile1=dict(n=[x[0] for x in p1], slack_ms=[round(x[1], 4) for x in p1]),
                profile2=dict(seeds=ok, n=[x[0] for x in p2], slack_ms=[round(x[1], 4) for x in p2]))
    return out


def rule_check(out):
    """Cross-check of the frame-size rule against the response-time bound: for every CAN XL case
    with a 64 B bulk frame and the artifact at the lowest priority (profile 1 at 2 Mbit/s, 800 B
    frame; profile 2 at 2 and 10 Mbit/s, 800 B as one frame or fragments of 64 or 256 B), the rule
    predicts a miss iff the admissible payload is smaller than the frame; compare with the bound."""
    fr = out["frame_rule"]; n = agree = adm = adm_miss = 0
    adm_by = {}   # v1.3: admissible cases by frame (64 B fragments over a 64 B bulk frame cannot add blocking)
    for r in out["seeds"]:
        if r["kind"] == "XL" and r["rdat"] == 2e6 and r["bulk"] == 64 and r["pos"] == "low":
            nmax = fr[f"XL2/{r['load']}"]["profile1"]["n"][r["seed"]-1]
            n += 1; agree += ((r["miss"] > 0) == (nmax < r["art_bytes"]))
            if nmax >= r["art_bytes"]:
                adm += 1; adm_miss += (r["miss"] > 0); k = f"p1/{r['art_bytes']}"; adm_by[k] = adm_by.get(k, 0) + 1
    for r in out["modern"]:
        if r["kind"] == "XL" and r["bulk"] == 64 and r["pos"] == "low" and r["art_bytes"] == 800:
            p2 = fr[f"XL{int(r['rdat']/1e6)}/{r['load']}"]["profile2"]
            nmax = p2["n"][p2["seeds"].index(r["seed"])]
            n += 1; agree += ((r["miss"] > 0) == (nmax < (r["frag"] or 800)))
            if nmax >= (r["frag"] or 800):
                adm += 1; adm_miss += (r["miss"] > 0); k = f"p2/{r['frag'] or 800}"; adm_by[k] = adm_by.get(k, 0) + 1
    return dict(cases=n, agree=agree, admissible=adm, admissible_miss=adm_miss, admissible_by_frame=adm_by,
                admissible_informative=adm - adm_by.get("p2/64", 0))


# ---------------------------------------------------------------- parts
def job_jitter(args):
    kind, rdat, bulk, load, posn, J, n_err, sim_runs = args
    msgs, _ = R.make_bg(kind, rdat, load, 7, bulk)
    msgs = [dict(m, J=J) for m in msgs]
    art = artifact(kind, rdat, 800); pos = position(len(msgs) - 1, posn)
    b = rta_j(msgs, art, pos, n_err); b0 = rta_j(msgs, None, pos, n_err)
    viol = None
    if sim_runs and n_err == 0:
        viol = 0
        for r in range(sim_runs):
            mR, ad = simulate_j(msgs, art, pos, 5.0, 7000 + r)
            viol += sum(1 for k, v in mR.items() if v > b[k] + 1e-9)
            viol += sum(1 for v in ad if v > b["ART"] + 1e-9)
    return dict(kind=kind, rdat=rdat, bulk=bulk, load=load, pos=posn, J_ms=J*1e3, n_err=n_err,
                bound_art_ms=b["ART"]*1e3, miss=misses(b, msgs), miss_base=misses(b0, msgs),
                n_msgs=len(msgs), sim_viol=viol)


def job_seed(args):
    kind, rdat, bulk, load, posn, seed, gen, size = args
    if gen == "modern":
        msgs, real = make_modern(kind, rdat, load, seed, bulk)
    else:
        msgs, real = R.make_bg(kind, rdat, load, seed, bulk)
    art = artifact(kind, rdat, size); pos = position(len(msgs) - 1, posn)
    b = rta_j(msgs, art, pos); b0 = rta_j(msgs, None, pos)
    return dict(kind=kind, rdat=rdat, bulk=bulk, load=load, pos=posn, seed=seed, gen=gen, art_bytes=size,
                n_msgs=len(msgs), real_load=round(real, 3), bound_art_ms=b["ART"]*1e3,
                miss=misses(b, msgs), miss_base=misses(b0, msgs))


def isotp_fd(size, rdat=2e6, stmin=0.0, ref="end"):
    """ISO 15765-2 over CAN FD with 64 B frames: FF + FC + CFs, block size 0.
    ref="end": STmin counted from the end of one CF to the start of the next (conservative reading,
    used in the text); ref="start": from the start of one CF to the start of the next."""
    if size <= 62:
        return dict(frames=1, fc=0, time_ms=R.ctime("FD", 64, rdat)*1e3)
    n_cf = math.ceil((size - 62)/63)
    c64 = R.ctime("FD", 64, rdat); cfc = R.ctime("FD", 8, rdat)
    gap = c64 + stmin if ref == "end" else max(stmin, c64)   # CF period: frame + STmin, or STmin start to start
    t = c64 + cfc + c64 + (n_cf - 1)*gap
    return dict(frames=1 + n_cf, fc=1, time_ms=t*1e3)


def hcrl_part(trace):
    import can_hcrl_sim as H
    rel, ids, dlcs = H.parse_trace(trace)
    info, kid = H.build_set(rel, ids, dlcs)
    per = [[] for _ in info]
    for t, k in zip(rel, kid): per[k].append(t)
    jit = []
    for m, ts in zip(info, per):
        T = m["T"]; worst = 0.0; w0 = ts[0]; win = []
        for t in ts + [float("inf")]:
            if t - w0 >= 1.0 or t == float("inf"):
                if len(win) > 1:
                    dev = [x - j*T for j, x in enumerate(win)]
                    worst = max(worst, max(dev) - min(dev))
                win = []; w0 = t
            win.append(t)
        jit.append(worst)
    out = {}
    for ci, cfg in enumerate(H.CONFIGS):
        name, kind, rdat, apay, N = cfg
        msgs = [dict(T=m["T"], C=H.frame_time(kind, m["n"], rdat), n=m["n"], J=j) for m, j in zip(info, jit)]
        Cf = R.ctime("XL", 800, rdat) if kind == "XL" else H.frame_time(kind, apay, rdat)
        art = dict(T=1.0, N=N, Cf=Cf)
        for pn in ("high", "mid", "low"):
            pos = position(len(msgs), pn)
            b = rta_j(msgs, art, pos); bz = rta_j([dict(m, J=0.0) for m in msgs], art, pos)
            b0 = rta_j(msgs, None, pos); b0z = rta_j([dict(m, J=0.0) for m in msgs], None, pos)
            out[f"{name}/{pn}"] = dict(bound_art_ms_J0=bz["ART"]*1e3, bound_art_ms_Jmeas=b["ART"]*1e3,
                                       miss_J0=misses(bz, msgs), miss_Jmeas=misses(b, msgs),
                                       miss_base_J0=misses(b0z, msgs), miss_base_Jmeas=misses(b0, msgs))
    return dict(jitter_ms={f"{m['id']:04x}": round(j*1e3, 3) for m, j in zip(info, jit)}, rows=out)


# ---------------------------------------------------------------- handshake composition
# Computation times reported in the corpus, AURIX TC397 at 300 MHz, one core (ms):
#   Kyber-512 (reference impl.) KeyGen/Encaps/Decaps 2.40/2.91/3.17 -- Winkler et al., escar Europe 2021
#   Dilithium2 (round 3) Sign/Verify 23.1/7.1 (mean, -O2, one core) -- Sepulveda et al. 2022
COMP = dict(kg=2.40, enc=2.91, dec=3.17, sign=23.1, ver=7.1)

def handshake_part():
    import can_pqc_model as P
    PK, CT, SIG, VK = 800, 768, 2420, 1312
    TAG = 16                                   # key-confirmation MAC (assumption)
    variants = {"preprov": 0, "cert": VK + SIG}  # certificate = verification key + CA signature
    out = {}
    for vname, cert in variants.items():
        m1, m2, m3 = PK + SIG + cert, CT + SIG + cert, TAG
        nver = 1 + (1 if cert else 0)          # verify peer signature (+ certificate)
        comp = dict(A_pre=COMP["kg"] + COMP["sign"],
                    B=nver*COMP["ver"] + COMP["enc"] + COMP["sign"],
                    A_post=nver*COMP["ver"] + COMP["dec"])
        comp_total = sum(comp.values())
        buses = {}
        for name, f in (("CC-500k", lambda n: P.frames(n, 8)*135/500e3),
                        ("FD-2M", lambda n: P.fd_artifact_time(n, 2e6)),
                        ("FD-5M", lambda n: P.fd_artifact_time(n, 5e6)),
                        ("XL-2M", lambda n: P.xl_artifact_time(n, 2e6)),
                        ("XL-10M", lambda n: P.xl_artifact_time(n, 10e6))):
            b = [f(m)*1e3 for m in (m1, m2, m3)]
            buses[name] = dict(msg_ms=[round(x, 3) for x in b], bus_ms=round(sum(b), 3),
                               total_ms=round(sum(b) + comp_total, 3),
                               bus_share=round(sum(b)/(sum(b) + comp_total), 3))
        iso = {f"STmin={st*1e3:g}ms": round(sum(isotp_fd(m, 2e6, st)["time_ms"] for m in (m1, m2)) +
                                            P.fd_artifact_time(m3, 2e6)*1e3, 3) for st in (0.0, 0.001)}
        iso["STmin=1ms_start_to_start"] = round(sum(isotp_fd(m, 2e6, 0.001, "start")["time_ms"] for m in (m1, m2)) +
                                                P.fd_artifact_time(m3, 2e6)*1e3, 3)
        out[vname] = dict(bytes=[m1, m2, m3], frames_FD=[P.frames(m, 64) for m in (m1, m2, m3)],
                          frames_XL=[P.frames(m, 2048) for m in (m1, m2, m3)],
                          frames_CC=[P.frames(m, 8) for m in (m1, m2, m3)],
                          comp_ms={k: round(v, 2) for k, v in comp.items()}, comp_total_ms=round(comp_total, 2),
                          bus=buses, isotp_FD2M_bus_ms=iso)
    return out


# ---------------------------------------------------------------- handshake under load, rate of exchanges
HS_CONFIGS = [("FD", 2e6, 64, 64), ("FD", 5e6, 64, 64), ("XL", 2e6, 64, 64), ("XL", 2e6, 64, 2048),
              ("XL", 2e6, 2048, 2048), ("XL", 10e6, 64, 64), ("XL", 10e6, 2048, 2048)]
# (kind, rate, bulk frame of the control profile, frame size used for the handshake messages)
HS_MSGS = (3220, 3188, 16)                                         # M1, M2, M3 (pre-provisioned keys)
SIGN_MAX = 121.409   # largest Dilithium2 signing time on the TC397 (Sepulveda et al. 2022, Tab. I)


def art_exact(kind, rdat, size, frame, T=1.0):
    """Artifact of `size` bytes in frames of up to `frame` bytes, each frame costed at its real size
    (CAN FD frames padded to 64 B, as in the frame model)."""
    sizes, left = [], size
    while left > 0:
        n = min(left, frame); sizes.append(64 if kind == "FD" else n); left -= n
    Cs = [R.ctime(kind, n, rdat) for n in sizes]
    return dict(T=T, N=len(Cs), Cf=max(Cs), Cs=Cs)


def job_hs_load(args):
    kind, rdat, bulk, frame, load, seed, runs = args
    msgs, _ = R.make_bg(kind, rdat, load, seed, bulk)
    pos = position(len(msgs) - 1, "low")
    bnd, smed, smax, nobs = [], [], [], []
    for m in HS_MSGS:
        art = art_exact(kind, rdat, m, frame)
        bnd.append(rta_j(msgs, art, pos)["ART"]*1e3)
        obs = []
        for r in range(runs):
            _, done = simulate_j(msgs, art, pos, HS_HORIZON, 9000 + 97*seed + r)
            obs += done
        obs.sort(); n = len(obs)
        smed.append((obs[(n-1)//2] + obs[n//2])/2*1e3); smax.append(obs[-1]*1e3); nobs.append(n)
    return dict(kind=kind, rdat=rdat, bulk=bulk, frame=frame, load=load, seed=seed,
                msg_bound_ms=[round(x, 3) for x in bnd], bus_bound_ms=round(sum(bnd), 3),
                msg_sim_median_ms=[round(x, 3) for x in smed], bus_sim_median_ms=round(sum(smed), 3),
                msg_sim_max_ms=[round(x, 3) for x in smax], bus_sim_max_ms=round(sum(smax), 3),
                samples_per_msg=nobs)


HS_HORIZON = 5.0


def hs_load_part(seeds=range(1, 21), runs=20):
    """M1, M2 and M3 each queued below all periodic control messages of profile 1 (above the bulk
    frame), frames at real size, each simulated separately (`runs` random-phase runs of HS_HORIZON s,
    artifact released every 1 s, about 100 completions per message and set). Per set: sum over the
    three messages of the median completion time (typical bus time of one exchange), sum of the largest
    observed completion times, and sum of the bounds. Shares pair like with like: the median sum with
    the mean computation, the bound with the computation that uses the largest of the 100 measured
    signing times for both signatures."""
    comp = COMP["kg"] + COMP["sign"] + (COMP["ver"] + COMP["enc"] + COMP["sign"]) + (COMP["ver"] + COMP["dec"])
    comp_max = comp + 2*(SIGN_MAX - COMP["sign"])
    jobs = [(k, r, b, f, l, s, runs) for (k, r, b, f) in HS_CONFIGS for l in (0.3, 0.5, 0.7) for s in seeds]
    with Pool() as pool:
        rows = pool.map(job_hs_load, jobs)
    med = lambda v: (sorted(v)[len(v)//2 - 1] + sorted(v)[len(v)//2])/2
    summ = {}
    for (k, r, b, f) in HS_CONFIGS:
        for l in (0.3, 0.5, 0.7):
            sel = [x for x in rows if (x["kind"], x["rdat"], x["bulk"], x["frame"], x["load"]) == (k, r, b, f, l)]
            mb = med([x["bus_bound_ms"] for x in sel])
            mm = med([x["bus_sim_median_ms"] for x in sel])
            mx = med([x["bus_sim_max_ms"] for x in sel])
            summ[f"{k}{int(r/1e6)}/{b}/f{f}/{l}"] = dict(
                bound_median_ms=round(mb, 3), sim_typical_median_ms=round(mm, 3),
                sim_max_median_ms=round(mx, 3),
                comp_mean_ms=round(comp, 2), comp_max_ms=round(comp_max, 2),
                share_typical_mean=round(mm/(mm + comp), 3), share_bound_max=round(mb/(mb + comp_max), 3),
                typical_exceeds_comp_sets=sum(1 for x in sel if x["bus_sim_median_ms"] > comp),
                min_samples_per_msg=min(min(x["samples_per_msg"]) for x in sel))
    return dict(rows=rows, summary=summ)


def job_rate(args):
    k, r, b, f, l, s = args
    grid = [0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0]
    msgs, _ = R.make_bg(k, r, l, s, b)
    U = sum(m["C"]/m["T"] for m in msgs)
    out = []
    for pn in ("high", "mid", "low"):
        pos = position(len(msgs) - 1, pn)
        mis = {}
        for Ta in grid:
            arts = [art_exact(k, r, m, f, Ta) for m in HS_MSGS]
            if U + sum(_tot(a)/Ta for a in arts) >= 1.0:      # bus overloaded
                mis[Ta] = None; continue
            mis[Ta] = misses(rta_j(msgs, arts, pos), msgs)
        ref = mis[10.0]
        tmin = min(Ta for Ta in grid if all(mis[t] == ref for t in grid if t >= Ta))
        m1 = misses(rta_j(msgs, art_exact(k, r, HS_MSGS[0], f, 10.0), pos), msgs)
        out.append(dict(kind=k, rdat=r, bulk=b, frame=f, load=l, seed=s, pos=pn, miss_single=ref,
                        miss_M1_only=m1, miss_base=misses(rta_j(msgs, None, pos), msgs), Ta_min_s=tmin,
                        miss_by_Ta={str(t): mis[t] for t in grid}))
    return out


def rate_part(seeds=range(1, 21)):
    """Effect of the rate of exchanges. M1, M2 and M3 are three sporadic streams of period T_a at the
    high, middle or low position, frames at real size; their worst-case phasing ignores the computation
    between them, so the bound is pessimistic. For each set: misses with T_a = 10 s (one exchange per
    busy period), misses with M1 alone, and the smallest T_a, on a grid, from which the misses equal the
    value at 10 s (None = bus overloaded at that T_a)."""
    jobs = [(k, r, b, f, l, s) for (k, r, b, f) in HS_CONFIGS for l in (0.3, 0.5, 0.7) for s in seeds]
    with Pool() as pool:
        res = pool.map(job_rate, jobs)
    return [x for lst in res for x in lst]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", default="normal_run_data.txt")
    ap.add_argument("--out", default="results_jcs.json")
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    loads, poss = (0.3, 0.5, 0.7), ("high", "mid", "low")
    # self-check: rta_j == rta when J = 0 and n_err = 0
    for (kind, rdat, bulk) in CONFIGS:
        msgs, _ = R.make_bg(kind, rdat, 0.5, 7, bulk); art = artifact(kind, rdat, 800)
        b1, _ = R.rta(msgs, art, len(msgs)//2); b2 = rta_j(msgs, art, len(msgs)//2)
        assert all(abs(b1[k] - b2[k]) < 1e-12 for k in b1), "rta_j differs from rta"
    seeds = range(1, 6) if a.quick else range(1, 21)
    simr = 2 if a.quick else 10
    J1 = [(c, l, p, J, e, simr if J > 0 else 0) for c in CONFIGS for l in loads for p in poss
          for J in (0.0, 0.0005, 0.001, 0.002, 0.005) for e in (0, 1)]   # v1.3: 2 and 5 ms added
    jobs_j = [(c[0], c[1], c[2], l, p, J, e, s) for c, l, p, J, e, s in J1]
    jobs_s = [(c[0], c[1], c[2], l, p, s, "base", 800) for c in CONFIGS for l in loads for p in poss for s in seeds]
    jobs_c = [(c[0], c[1], c[2], l, p, 7, "base", sz) for c in CONFIGS for l in loads for p in poss for sz in (64, 128)]
    feas = {}
    for c in CONFIGS:
        for l in loads:
            ok, tried = feasible_modern_seeds(c[0], c[1], c[2], l, want=len(seeds))
            feas[f"{c[0]}{int(c[1]/1e6)}/{c[2]}/{l}"] = dict(seeds=ok, tried=tried)
    jobs_m = []
    for c in CONFIGS:
        frags = (None,) if c[0] == "FD" else (None, 64, 256)
        for l in loads:
            for s in feas[f"{c[0]}{int(c[1]/1e6)}/{c[2]}/{l}"]["seeds"]:
                for p in poss:
                    for sz in (800, 64):
                        for fr in (frags if sz == 800 else (None,)):
                            jobs_m.append((c[0], c[1], c[2], l, p, s, sz, fr))
    with Pool() as pool:
        rj = pool.map(job_jitter, jobs_j)
        rs = pool.map(job_seed, jobs_s)
        rc = pool.map(job_seed, jobs_c)
        rm = pool.map(job_modern, jobs_m)
    iso = {name: {f"STmin={st*1e3:g}ms": isotp_fd(sz, 2e6, st) for st in (0.0, 0.001, 0.005)}
           for name, sz in (("ML-KEM-512 pk", 800), ("ML-KEM-512 ct", 768), ("FN-DSA-512 sig", 666),
                            ("ML-DSA-44 sig", 2420))}
    for name, sz in (("ML-KEM-512 pk", 800), ("ML-KEM-512 ct", 768), ("FN-DSA-512 sig", 666), ("ML-DSA-44 sig", 2420)):
        for st in (0.001, 0.005):
            iso[name][f"STmin={st*1e3:g}ms_start_to_start"] = isotp_fd(sz, 2e6, st, "start")
        iso[name]["frame_model"] = dict(frames=math.ceil(sz/64), time_ms=math.ceil(sz/64)*R.ctime("FD", 64, 2e6)*1e3)
    out = dict(jitter=rj, seeds=rs, classic=rc, modern=rm, modern_feasibility=feas, isotp=iso, handshake=handshake_part(), frame_rule=frame_rule_part(seeds))
    out["rule_check"] = rule_check(out)
    out["handshake_load"] = hs_load_part(seeds)
    out["rate"] = rate_part(seeds)
    try:
        out["hcrl"] = hcrl_part(a.trace)
    except FileNotFoundError:
        out["hcrl"] = None
    json.dump(out, open(a.out, "w"), indent=1)
    print("wrote", a.out, {k: (len(v) if isinstance(v, list) else "ok") for k, v in out.items()})
