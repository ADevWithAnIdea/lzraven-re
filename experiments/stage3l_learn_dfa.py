#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3l: Verify d=1, d=2 matched literal rates/pos-independence, then learn complete 17x14 DFA."""

import json
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from oracle.rans_craft import RansEncoder


def encode_delta(enc: RansEncoder, delta: int):
    v = (delta << 1) | 1
    nb = v.bit_length() - 1
    enc.add_bypass(nb, 5)
    enc.add_bypass(v & ((1 << nb) - 1), nb)


def update_cdf(cdf, sym, rate):
    out = list(cdf)
    for j in range(15):
        if j < sym:
            out[j] = cdf[j] + ((32 * (j + 1) - cdf[j]) >> rate)
        else:
            out[j] = cdf[j] - ((cdf[j] - (16384 - 32 * (15 - j))) >> rate)
    out[15] = 16384
    return out


def sym_cf(cdf, s):
    lo = 0 if s == 0 else cdf[s - 1]
    return lo, cdf[s] - lo


def make_cdf(counts):
    cdf = []; s = 0
    for c in counts: s += c * 256; cdf.append(s)
    return cdf


UNIFORM = [1024 * (j + 1) for j in range(16)]
LIT_CMD = make_cdf([17, 1, 1, 1, 1, 1, 1, 17, 17, 1, 1, 1, 1, 1, 1, 1])
MAT_CMD = make_cdf([17, 17, 17, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1])

RAW512 = bytearray(524288)
for i in range(0, 524288, 4):
    struct.pack_into("<I", RAW512, i, ((i // 4) * 2654435761) & 0xFFFFFFFF)
RAW512[-256:] = b"\x55" * 256
RAW512 = bytes(RAW512)
PREFIX = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(RAW512) << 12) | 1) + RAW512
TERM = struct.pack("<I", 0)


def decode_raw(pl, blk):
    dec = oracle.decode(PREFIX + struct.pack("<I", len(pl) << 12) + pl + TERM, 524288 + blk + 64)
    return dec[524288:] if len(dec) == 524288 + blk else b""


def verify_d1_d2_rates():
    print("=== 1. Verify d=1 and d=2 matched_hi & matched_lo rates (with rep0=64 so match_byte is ALWAYS 0x55!) ===")
    for depth in [1, 2]:
        for which in ["hi", "lo"]:
            # Run 1: fresh match c=0 dist=64 (d1=3, d2=15) len=2 -> rep0=64, match_byte=0x55!
            #        depth dummy lits of 0x44 (h=4 != 5 -> uses matched_hi[lam][1][5] and normal_lo!)
            #        TARGET lit at `depth`: write 0x55 (h=5 == m_hi, l=5)!
            # Run 2: rep0_short (cmd=8, still dist=64!) len=3 (so pos%4 DIFFERS from Run 1!)
            #        depth dummy lits of 0x44 (update matched_hi[lam][1][5] with exact rate=6!)
            #        PROBE lit at `depth`: probe hi[0] or lo[0] (with h=5)!
            c_mhi = [update_cdf(UNIFORM, 4, 6) for _ in range(depth)]
            # Wait: at Run 1, dummy lit 0 was at pos=2 (depth 0), dummy lit 1 (if depth=2) at pos=3 (depth 1),
            # TARGET at pos=2+depth.
            # Run 2: Match 2 at pos=3+depth, len=3 -> ends at pos=6+depth!
            # Dummy lit 0 at pos=6+depth (pos%4 = (2+depth)%4 != 2 -> normal_lo is FRESH!)
            # PROBE at pos=6+2*depth!
            # Check: is is_match at Run 2 dummy lits fresh?
            #   Run 1 d=0 was at pos%4=2; Run 2 d=0 is at pos%4=(6+depth)%4 = (2+depth)%4 (3 for d=1, 0 for d=2 -> FRESH!)
            #   Run 1 d=1 (if d=2) was at pos%4=3; Run 2 d=1 is at pos%4=(7+2)%4 = 1 -> FRESH!
            #   Run 1 TARGET was at pos%4=(2+depth)%4; Run 2 PROBE is at pos%4=(6+2*depth)%4 (0 for d=1 != 3; 2 for d=2 != 0 -> FRESH!)
            #   And Match 1 was cmd=0 at state 0; Match 2 is cmd=8 at state(depth+1) (fresh lit state -> cmd=8 is (10240, 4352)!)
            #   And Match 2 rep_short is fresh!
            # Wait: what if `depth == 2` and `d = 1` had rate 7 instead of 6? We'll test rate 6 and 7 for c_mhi[1]!
            for r_assume in ([6] if depth == 1 else [6, 7]):
                c_mhi_test = [update_cdf(UNIFORM, 4, 6)] + [update_cdf(UNIFORM, 4, r_assume) for _ in range(depth - 1)]
                outs = []
                for tval in [0, 1]:
                    enc = RansEncoder(b"\x00" * 32)
                    encode_delta(enc, 64)
                    # Match 1: fresh c=0 dist=64 (d1=3, d2=15) len=2
                    enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(0, 1024)
                    enc.add_sym(3 * 1024, 1024); enc.add_sym(15 * 1024, 1024)
                    for di in range(depth):
                        enc.add_sym(8192, 8192); enc.add_sym(4 * 1024, 1024); enc.add_sym(4 * 1024, 1024)
                    # TARGET lit = 0x55
                    enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
                    # Match 2: rep0_short len=3 (s=1)
                    enc.add_sym(0, 8192); enc.add_sym(10240, 4352); enc.add_sym(1 * 1024, 1024)
                    for di in range(depth):
                        enc.add_sym(8192, 8192)
                        enc.add_sym(*sym_cf(c_mhi_test[di], 4))
                        enc.add_sym(4 * 1024, 1024)
                    # PROBE lit at `depth`:
                    enc.add_sym(8192, 8192)
                    if which == "hi":
                        ps = enc.slot; enc.add_sym(100, 1); enc.add_sym(100, 900)
                    else:
                        enc.add_sym(5 * 1024 + 100, 800)
                        ps = enc.slot; enc.add_sym(100, 1)
                    rem = 32 - (2 + depth + 1 + 3 + depth + 1)
                    enc.add_sym(0, 4000); enc.add_sym(15500, 100)
                    enc.add_sym((rem - 18) * 1024 + 100, 800)
                    tail = bytearray(32); struct.pack_into("<I", tail, ps * 4, tval)
                    enc.tail_words = struct.unpack("<8I", tail)
                    dec = decode_raw(enc.finish(), 64)
                    if not dec: outs = None; break
                    outs.append(struct.unpack_from("<I", dec, 32 + ps * 4)[0])
                f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
                if depth == 1 or f is not None:
                    print(f"  depth={depth} {which}_nib[0] (r_assume={r_assume}, diff pos%4): freq={f} (1008=rate6, 1016=rate7, 1024=diff ctx)")


# ==============================================================================
# PART 2: EXACT 17x14 DFA LEARNER
# ==============================================================================
class ExactSim:
    """Exact simulator of all LZRAVEN CDFs for known states."""

    def __init__(self, is_mat, lam, trans):
        self.is_mat = is_mat
        self.lam = lam
        self.trans = trans
        self.reset()

    def reset(self):
        self.state = 0
        self.pos = 0
        self.reps = [1, 1, 1, 1]
        self.im = {}
        self.cmd = {}
        self.rs = [list(UNIFORM) for _ in range(4)]
        self.ms1 = [[list(UNIFORM) for _ in range(4)] for _ in range(7)]
        self.me10 = list(UNIFORM)
        self.mr2 = [list(UNIFORM) for _ in range(4)]
        self.me14 = list(UNIFORM)
        self.ls1 = [list(UNIFORM) for _ in range(4)]
        self.le10 = list(UNIFORM)
        self.lr2 = [list(UNIFORM) for _ in range(4)]
        self.le14 = list(UNIFORM)
        self.d1 = [list(UNIFORM) for _ in range(7)]
        self.d2 = [list(UNIFORM) for _ in range(7)]
        self.lit_nhi = {}
        self.lit_nlo = {}
        self.lit_mhi = {}
        self.lit_mlo = {}

    def _im(self, s, ps):
        return self.im.get((s, ps), 8192)

    def _upd_im(self, s, ps, bit):
        p = self._im(s, ps)
        p = p + ((16384 - p) >> 5) if bit else p - (p >> 5)
        self.im[(s, ps)] = p

    def _cmd(self, s):
        if s not in self.cmd:
            self.cmd[s] = list(MAT_CMD if self.is_mat[s] else LIT_CMD)
        return self.cmd[s]

    def _e16(self, enc, cdf, sym, rate):
        lo, f = sym_cf(cdf, sym)
        enc.add_sym(lo, f)
        cdf[:] = update_cdf(cdf, sym, rate)

    def _elad(self, enc, s1a, e10, r2a, e14, v):
        ps = self.pos & 3
        if v <= 9:
            self._e16(enc, s1a[ps], v, 6)
        elif v <= 25:
            self._e16(enc, s1a[ps], 10, 6)
            self._e16(enc, e10, v - 10, 6)
        else:
            s1 = (v + 150) // 16
            r2 = (v + 150) % 16
            self._e16(enc, s1a[ps], s1, 6)
            self._e16(enc, r2a[ps], r2, 6)

    def step(self, enc, cmd, length=None, next_state=None):
        """Emit cmd (0..15 or 16=lit). Always keeps output bytes 0x55 so prev_byte=0x55, match_byte=0x55!"""
        ps = self.pos & 3
        if cmd == 16:
            p = self._im(self.state, ps)
            enc.add_sym(p, 16384 - p)
            self._upd_im(self.state, ps, 0)
            lam = self.lam[self.state]
            hi, lo = 5, 5
            if lam < 3:
                ch = self.lit_mhi.setdefault((lam, 1, 5), list(UNIFORM))
                self._e16(enc, ch, hi, 6)
                cl = self.lit_mlo.setdefault((lam, 5), list(UNIFORM))
                self._e16(enc, cl, lo, 6)
            else:
                ch = self.lit_nhi.setdefault((1, ps), list(UNIFORM))
                self._e16(enc, ch, hi, 7)
                cl = self.lit_nlo.setdefault((1, ps, hi), list(UNIFORM))
                self._e16(enc, cl, lo, 7)
            self.pos += 1
        else:
            p = self._im(self.state, ps)
            enc.add_sym(0, p)
            self._upd_im(self.state, ps, 1)
            self._e16(enc, self._cmd(self.state), cmd, 6)
            if 0 <= cmd <= 6:
                L = length if length is not None else 2
                self._elad(enc, self.ms1[cmd], self.me10, self.mr2, self.me14, L - 2)
                self._e16(enc, self.d1[cmd], 0, 7)
                self._e16(enc, self.d2[cmd], 0, 7)
                if cmd == 0:
                    dist = 1
                else:
                    kk = 4 * cmd
                    enc.add_bypass(0, kk - 2)
                    dist = (4 << (kk + 2)) + 1
                self.reps = [dist, self.reps[0], self.reps[1], self.reps[2]]
                self.pos += L
            elif cmd == 7:
                self.pos += 1
            elif 8 <= cmd <= 11:
                r = cmd - 8
                L = length if length is not None else 2
                self._e16(enc, self.rs[ps], L - 2, 6)
                dist = self.reps[r]
                self.reps = [dist] + [self.reps[i] for i in range(4) if i != r]
                self.pos += L
            elif 12 <= cmd <= 15:
                r = cmd - 12
                L = length if length is not None else 18
                self._elad(enc, self.ls1, self.le10, self.lr2, self.le14, L - 18)
                dist = self.reps[r]
                self.reps = [dist] + [self.reps[i] for i in range(4) if i != r]
                self.pos += L
        self.state = next_state if next_state is not None else self.trans[(self.state, cmd)]


def learn_full_dfa():
    print("\n=== 2. Discovering all 14 states and all 17x14 transitions of RavUpdateState.lut ===")
    # Use a 512 KiB raw block filled ENTIRELY with 0x55!
    # Wait: if the ENTIRE 512 KiB raw block is 0x55, then EVERY distance 1..524288 copies 0x55,
    # so `prev_byte` and `match_byte` are ALWAYS 0x55 regardless of `cmd = 0, 1, 2, 3`!!
    raw_all55 = b"\x55" * 524288
    pref55 = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(raw_all55) << 12) | 1) + raw_all55

    def dec55(pl, blk):
        dec = oracle.decode(pref55 + struct.pack("<I", len(pl) << 12) + pl + TERM, 524288 + blk + 64)
        return dec[524288:] if len(dec) == 524288 + blk else b""

    def step_len(c):
        if c in (16, 7): return 1
        if c >= 12: return 18
        return 2

    # State tables we build incrementally:
    # State 0 = initial state (is_mat=False, lam=4)
    paths = {0: []}
    is_mat = {0: False}
    lam = {0: 4}
    trans = {}

    def probe_is_mat(path):
        """Measure whether state reached by `path` uses MAT_CMD (True) or LIT_CMD (False)."""
        # Emit path, then probe cmd=1 (v=4400)!
        # Note: if path visits the target state earlier, cmd=1 freq is still ~256 (lit) vs ~4352 (mat).
        plen = sum(step_len(c) for c in path)
        blk = max(64, 32 + plen + 20)
        rem = blk - 32 - plen
        outs = []
        for tval in [0, 1]:
            m = ExactSim(is_mat, lam, trans)
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, blk)
            for c in path[:-1]:
                m.step(enc, c)
            m.step(enc, path[-1], next_state=0)
            enc.add_sym(0, 4000)  # is_match=1 (last use of slot? Wait: if >8 syms after, no, only 5 syms after!)
            ps = enc.slot
            enc.add_sym(4580, 1)  # PROBE cmd=1! (safe even after 1 hit of cmd=0 moves cdf[0] 4352->4533!)
            # len = rem (match base 2 -> v = rem - 2)
            v = rem - 2
            if v <= 9:
                enc.add_sym(v * 1024 + 100, 800)
            elif v <= 25:
                enc.add_sym(10 * 1024 + 100, 800); enc.add_sym((v - 10) * 1024 + 100, 800)
            else:
                s1 = (v + 150) // 16; r2 = (v + 150) % 16
                enc.add_sym(s1 * 1024 + 100, 800); enc.add_sym(r2 * 1024 + 100, 800)
            enc.add_sym(100, 800); enc.add_sym(100, 800); enc.add_bypass(0, 2)
            tail = bytearray(32); struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = dec55(enc.finish(), blk)
            if not dec:
                return None
            outs.append(struct.unpack_from("<I", dec, blk - 32 + ps * 4)[0])
        freq1 = (outs[1] - outs[0]) & 0xFFFFFFFF
        return freq1 > 2000

    def probe_lam(path, state_is_mat):
        """Determine exact lam in {0, 1, 2, 3} (where 3 means >=3 normal) for a newly discovered state!"""
        if state_is_mat:
            return 0
        # Test how many consecutive literals (0x55) from this state still use matched_lo (separate from state 0)!
        # Emit lit0 = 0x55 at pos=0 (state 0, mutates normal_lo[1, 0, 5] -> freq 1016).
        # Then emit `path` + `k` literals, padded with a match BEFORE `path`? No, just check if literal 0 at `path`
        # uses matched_lo vs normal_lo! Even simpler: we can test if `state(path)`'s literal hi_nib has rate 6
        # (matched, lam < 3) vs rate 7 (normal, lam >= 3), AND if lam < 3, check how many literals until normal!
        # Wait: even simpler! To distinguish lam=1 vs lam=2 vs lam=3:
        #   - Emit lit0=0x55 at pos=0 (state 0 -> hits normal_lo[prev>>6=1, pos%4=0, hi=5]).
        #   - Emit `path` (if we need to land at pos%4==0, we can adjust the length of ANY match in `path` by +0..+3!).
        #     Note: every non-zero state is reached by a path containing at least one match!
        #   - For k = 0, 1, 2: adjust first match length in `path` so `(1 + len(path) + k) % 4 == 0`,
        #     emit `k` dummy lits (0x44), then PROBE `lo_nib[0]` (with h=5)!
        #     If `freq == 1016` -> reached `lam >= 3` (normal_lo)!
        #     Smallest k where `freq == 1016` gives `lam = 3 - k`!!
        #     Wait: if k=0 gives 1016 -> lam = 3 (or 4)!
        #           if k=1 gives 1016 -> lam = 2!
        #           if k=2 gives 1016 -> lam = 1!
        #           if k=3 gives 1016 -> lam = 0!
        # Find a match step in `path` whose length we can vary by 0..3 (any c in 0..3 or 8..15)!
        adj_idx = next((i for i, c in enumerate(path) if c in (0, 1, 2, 3, 8, 9, 10, 11, 12, 13, 14, 15)), None)
        if adj_idx is None:
            # Path has only cmd 7 and 16: prepend a cmd 0? No, wait: state 0 -> cmd 7 -> ...
            # Just emit 0..3 extra state-0 literals BEFORE `path`! (State 0 + lit -> State 0!)
            pass
        for k in range(4):
            # Adjust leading state-0 literals (1..4) so that probe lands on pos%4 == 0!
            base_len = sum(step_len(c) for c in path) + k
            n_lead = (4 - (base_len % 4)) % 4
            if n_lead == 0:
                n_lead = 4  # at least 1 lit0 at pos=0 to mutate normal_lo[1, 0, 5]!
            #Wait: lit0 is at pos=0, then n_lead-1 dummy lits (0x44) at pos=1..n_lead-1!
            total_pos = n_lead + base_len  # 0 mod 4!
            blk = max(64, 32 + total_pos + 1 + 18)
            rem = blk - 32 - (total_pos + 1)
            outs = []
            for tval in [0, 1]:
                m = ExactSim(is_mat, lam, trans)
                enc = RansEncoder(b"\x00" * 32)
                encode_delta(enc, blk)
                # n_lead literals in state 0 (all 0x55 -> lit0 at pos=0 mutates normal_lo[1, 0, 5]!)
                for _ in range(n_lead):
                    m.step(enc, 16)
                for c in path[:-1]:
                    m.step(enc, c)
                m.step(enc, path[-1], next_state=0)
                # k dummy literals (use fresh-ish 0x44: h=4, l=4; wait: at depth 0..2, 0x44 has h!=5 -> normal_lo at pos%4!=0!)
                # Wait: what if `k` literals reuse a slot? Just keep freqs exact enough (all fresh uniform 1024)!
                for _ in range(k):
                    enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
                # PROBE lo_nib[0] with h=5 at pos%4 == 0!
                enc.add_sym(8192, 8192)
                enc.add_sym(5 * 1024 + 100, 800)
                ps = enc.slot; enc.add_sym(100, 1)
                # Finish: rep0_long len=rem
                enc.add_sym(0, 4000); enc.add_sym(15500, 100)
                v = rem - 18
                if v <= 9:
                    enc.add_sym(v * 1024 + 100, 800)
                elif v <= 25:
                    enc.add_sym(10 * 1024 + 100, 800); enc.add_sym((v - 10) * 1024 + 100, 800)
                else:
                    s1 = (v + 150) // 16; r2 = (v + 150) % 16
                    enc.add_sym(s1 * 1024 + 100, 800); enc.add_sym(r2 * 1024 + 100, 800)
                tail = bytearray(32); struct.pack_into("<I", tail, ps * 4, tval)
                enc.tail_words = struct.unpack("<8I", tail)
                dec = dec55(enc.finish(), blk)
                if not dec: outs = None; break
                outs.append(struct.unpack_from("<I", dec, blk - 32 + ps * 4)[0])
            if outs is None:
                continue
            f = (outs[1] - outs[0]) & 0xFFFFFFFF
            if f == 1016:
                return 3 - k
        return 3

    def states_equal(known_s, path_cand):
        """Exact black-box equivalence test: does `path_cand` reach `known_s`?

        Method:
          1. Run `paths[known_s]` -> arrives at `known_s`.
          2. Emit TAG: `cmd = tag_cmd` (in {15, 14, 13, 12}, NOT in paths[known_s] or path_cand!)
             Wait: after emitting `tag_cmd`, we are in some match state M (lam=0)!
             We DON'T need to know which match state M is!
             From ANY match state M, emit 4 literals (0x55):
             - lit 0 (lam=0 -> matched_hi/lo, rate 6)
             - lit 1 (lam=1 -> matched_hi/lo, rate 6)
             - lit 2 (lam=2 -> matched_hi/lo, rate 6)
             - lit 3 (lam=3 -> normal_hi/lo, rate 7) -> NOW WE ARE GUARANTEED BACK IN STATE 0!!
             Wait: what if `M`'s `is_match[M][pos%4]` or the intermediate states' `is_match` was hit during
             `paths[known_s]`? To guarantee ALL 4 reset literals see 100% FRESH `is_match` AND NEVER collide
             with `path_cand`, we just need `tag_cmd` + 4 lits to work with exact freqs!
             EVEN BETTER: instead of tagging `known_s` BEFORE `path_cand`, what if `path_cand` is shorter?
             Wait: if we ALWAYS learn `trans[(s, 16)]` AND `trans[(s, 15)]` (or wait — we only need `trans[(s, 16)]`
             for ALL states!) No: in step 2, after `tag_cmd`, we don't know `M`, so `is_match[M][pos%4]` is FRESH
             UNLESS `paths[known_s]` ALREADY hit `(M, pos%4)`! Since `paths[known_s]` has length <= 3, it hit AT MOST
             3 `(state, pos%4)` pairs — and we can pick the length of `tag_cmd` (18, 19, 20, or 21!) so that the
             4 reset literals land on `pos%4` values that were NEVER hit!!
             Wait: actually `lit 0,1,2,3` hit 4 DIFFERENT states (`lam=0,1,2,3`), so just check!
             Wait: what if `paths[known_s]` ALSO hit `matched_hi[0..2]` or `matched_lo[0..2]`?!
             Our `ExactSim` ALREADY tracks `lit_mhi`, `lit_mlo`, `lit_nhi`, `lit_nlo` ONLY by `(lam, ...)` — NOT by `state`!!
             SO `ExactSim` ALREADY KNOWS THE EXACT LITERAL CDFs FOR ALL 4 RESET LITERALS EVEN WITHOUT KNOWING `M`!!
             And for `is_match` during the 4 reset literals: since `paths[known_s]` has length <= 3 and we NEVER
             re-visit `M` during `paths[known_s]` (BFS shortest paths have NO repeated states!), `is_match` on those
             4 reset literals is 100% FRESH (8192) unless `known_s` itself is one of them — and even if `known_s` IS
             one of them, `known_s` was NEVER given a literal at the same `pos%4` if we shift `tag_cmd` length by 18..21!
          3. Now we are in state 0! Run `path_cand`!
             (Wait: if `path_cand` visits `known_s` BEFORE its final step, `ExactSim` knows `known_s` had `cmd_cdf[known_s]`
             mutated by `tag_cmd`, and `ExactSim` ALREADY updated `cmd_cdf[known_s]` in step 2!!)
          4. PROBE `cmd_cdf[cand]` at `tag_cmd`!
             - If `freq` > 350 (i.e. ~501, mutated by step 2!): **EQUAL (`True`)**!
             - If `freq` < 350 (i.e. ~256, untouched!): **NOT EQUAL (`False`)**!
        """
        path_k = paths[known_s]
        used = set(path_k) | set(path_cand)
        tag_cmd = next(c for c in [15, 14, 13, 12] if c not in used)
        # Note: if `known_s == 0`, path_k == []!
        # Choose tag_len in [18, 19, 20, 21] (default 18; try others if decode ever fails due to is_match collision)
        for tag_len in [18, 19, 20, 21]:
            plen_k = sum(step_len(c) for c in path_k)
            plen_c = sum(step_len(c) for c in path_cand)
            # After path_cand, probe tag_cmd with len=18!
            total_coded = plen_k + tag_len + 4 + plen_c + 18
            blk = total_coded + 32
            outs = []
            for tval in [0, 1]:
                m = ExactSim(is_mat, lam, trans)
                enc = RansEncoder(b"\x00" * 32)
                encode_delta(enc, blk)
                # 1. Run path_k -> arrives at known_s
                for c in path_k:
                    m.step(enc, c)
                assert m.state == known_s
                # 2. Emit tag_cmd at known_s (with length = tag_len)
                m.step(enc, tag_cmd, length=tag_len, next_state=-1)
                # 3. Emit 4 reset literals (lam = 0, 1, 2, 3 -> lands in state 0!)
                # Temporarily inject dummy states -1, -2, -3, -4 with lam 0, 1, 2, 3!
                for ri in range(4):
                    ps = m.pos & 3
                    enc.add_sym(8192, 8192)  # fresh is_match=0!
                    if ri < 3:
                        ch = m.lit_mhi.setdefault((ri, 1, 5), list(UNIFORM))
                        m._e16(enc, ch, 5, 6)
                        cl = m.lit_mlo.setdefault((ri, 5), list(UNIFORM))
                        m._e16(enc, cl, 5, 6)
                    else:
                        ch = m.lit_nhi.setdefault((1, ps), list(UNIFORM))
                        m._e16(enc, ch, 5, 7)
                        cl = m.lit_nlo.setdefault((1, ps, 5), list(UNIFORM))
                        m._e16(enc, cl, 5, 7)
                    m.pos += 1
                m.state = 0
                # 4. Run path_cand!
                for c in path_cand[:-1]:
                    m.step(enc, c)
                m.step(enc, path_cand[-1], next_state=0)
                # 5. PROBE cmd_cdf[cand] at tag_cmd!
                # Note: tag_cmd in {12,13,14,15} has initial cum = 15360 + (tag_cmd-12)*256!
                # If mutated once by tag_cmd, its cum drops by ~234 and its top rises by ~11,
                # so `15360 + (tag_cmd-12)*256 + 128` is ALWAYS strictly inside tag_cmd!
                probe_v = 15360 + (tag_cmd - 12) * 256 + 128
                enc.add_sym(0, 4000)  # is_match = 1
                ps = enc.slot
                enc.add_sym(probe_v, 1)  # PROBE tag_cmd!
                enc.add_sym(100, 800)    # s1 = 0 -> len = 18!
                tail = bytearray(32); struct.pack_into("<I", tail, ps * 4, tval)
                enc.tail_words = struct.unpack("<8I", tail)
                dec = dec55(enc.finish(), blk)
                if not dec:
                    outs = None; break
                outs.append(struct.unpack_from("<I", dec, blk - 32 + ps * 4)[0])
            if outs is not None:
                freq = (outs[1] - outs[0]) & 0xFFFFFFFF
                # Sanity check: untouched is ~256 (or slightly <256 if other cmds hit), mutated is ~501 (450..550)
                if 150 <= freq <= 330:
                    return False
                if 420 <= freq <= 600:
                    return True
                # If freq is weird (e.g. due to collision on is_match), try next tag_len!
        raise RuntimeError(f"states_equal inconclusive for known_s={known_s} path_cand={path_cand}")

    # BFS over all states and all commands [16, 0, 1, 2, 3, 7, 8, 9, 10, 11, 12, 13, 14, 15]!
    # Start with state 0 in queue!
    test_cmds = [16, 0, 1, 2, 3, 7, 8, 9, 10, 11, 12, 13, 14, 15]
    queue = [0]
    while queue:
        s = queue.pop(0)
        for c in test_cmds:
            path_cand = paths[s] + [c]
            cand_mat = probe_is_mat(path_cand)
            assert cand_mat is not None, f"probe_is_mat failed for s={s} c={c}"
            # Compare against all existing states with same is_mat!
            matched = None
            for ks in sorted(paths.keys()):
                if is_mat[ks] != cand_mat:
                    continue
                if states_equal(ks, path_cand):
                    matched = ks
                    break
            if matched is None:
                new_s = len(paths)
                paths[new_s] = path_cand
                is_mat[new_s] = cand_mat
                lam[new_s] = probe_lam(path_cand, cand_mat)
                trans[(s, c)] = new_s
                queue.append(new_s)
                print(f"  DISCOVERED state {new_s:2d}: path={path_cand} is_mat={cand_mat} lam={lam[new_s]}")
            else:
                trans[(s, c)] = matched

    print(f"\nTotal states discovered: {len(paths)}")
    print("State properties:")
    for s in sorted(paths.keys()):
        row = [trans[(s, c)] for c in test_cmds]
        print(f"  S{s:2d} (mat={int(is_mat[s])}, lam={lam[s]}, path={paths[s]}): " +
              " ".join(f"{c}:{trans[(s,c)]}" for c in test_cmds))

    # Save to results!
    out = {
        "n_states": len(paths),
        "test_cmds": test_cmds,
        "states": {str(s): {"path": paths[s], "is_mat": is_mat[s], "lam": lam[s]} for s in sorted(paths.keys())},
        "trans": {f"{s},{c}": trans[(s, c)] for s in sorted(paths.keys()) for c in test_cmds},
    }
    (pathlib.Path(__file__).resolve().parent.parent / "results" / "stage3_dfa.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    verify_d1_d2_rates()
    learn_full_dfa()
