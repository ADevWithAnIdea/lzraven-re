#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3k: Verify d=1,2,3 literal contexts/rates AND extract the entire 17x14 RavUpdateState.lut DFA."""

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


def make_cdf_from_counts(counts):
    cdf = []
    s = 0
    for c in counts:
        s += c * 256
        cdf.append(s)
    return cdf


UNIFORM = [1024 * (j + 1) for j in range(16)]
LIT_CMD_CDF = make_cdf_from_counts([17, 1, 1, 1, 1, 1, 1, 17, 17, 1, 1, 1, 1, 1, 1, 1])
MAT_CMD_CDF = make_cdf_from_counts([17, 17, 17, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1])

RAW512 = bytearray(524288)
for i in range(0, 524288, 4):
    struct.pack_into("<I", RAW512, i, ((i // 4) * 2654435761) & 0xFFFFFFFF)
RAW512[-64:] = b"\x55" * 64
RAW512 = bytes(RAW512)
PREFIX = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(RAW512) << 12) | 1) + RAW512
TERM = struct.pack("<I", 0)


def decode_raw(pl, blk):
    dec = oracle.decode(PREFIX + struct.pack("<I", len(pl) << 12) + pl + TERM, 524288 + blk + 64)
    return dec[524288:] if len(dec) == 524288 + blk else b""


def check_d1_d2_d3_literals():
    print("=== 1. Verify d=1, d=2 matched_hi/matched_lo rates & d=3 hi_nib after fresh match ===")
    # A. Check d=3 hi_nib after FRESH MATCH (cmd 0) vs state 0!
    # lit0 at pos=0 (state 0, prev=0x55): write 0x55
    # fresh match c=0 dist=16 len=4 -> pos=5 (state=match)
    # 3 dummy lits (0x55) -> pos=8 (pos%4=0, depth=3!)
    # PROBE hi_nib[0] at pos=8!
    for h_lit0 in [5]:
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, 64)
            enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2 * 1024, 1024); enc.add_sym(0, 1024); enc.add_sym(15 * 1024, 1024)
            for _ in range(3):
                enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            enc.add_sym(8192, 8192)
            ps = enc.slot; enc.add_sym(100, 1); enc.add_sym(100, 900)
            enc.add_sym(0, 4000); enc.add_sym(15500, 100); enc.add_sym(5 * 1024 + 100, 800)  # rem=23 -> s1=5
            tail = bytearray(32); struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = decode_raw(enc.finish(), 64)
            if not dec: outs = None; break
            outs.append(struct.unpack_from("<I", dec, 32 + ps * 4)[0])
        f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
        print(f"  d=3 after fresh match hi_nib[0] vs state 0: freq={f} (1016=SHARED, 1024=SEPARATE)")

    # B. Check d=1 matched_hi & matched_lo rate (and dependence on match_byte & pos%4) using TWO runs!
    # Wait: in Run 1, Match1 (rep0_short len=2 -> pos=2, match_byte=0x55), d0 lit=0x44 (h=4!=5, l=4), d1 lit=0x55 (h=5, l=5)!
    # Wait: in Run 2, Match2 (rep0_short len=2 -> pos=6), d0 lit=0x44 (h=4, l=4 -> SAME matched_hi[1][5] as Run 1's d0!),
    #       d1 lit = PROBE hi_nib[0] or lo_nib[0] (with h=5)!
    # Track exact updated CDFs for Run 2's d0 lit (rate=6 for matched_hi, rate=7 for normal_lo; is_match updated if same pos%4)!
    # Make Run 1 and Run 2 have DIFFERENT pos%4 for d0 and d1 by using L2 = 3 (so Run 1 d0 at pos=2, d1 at pos=3;
    # Run 2 d0 at pos=7 (pos%4=3 != 2!), d1 at pos=8 (pos%4=0 != 3!))!
    # That ALSO simultaneously tests if d=1 matched_hi & matched_lo are INDEPENDENT of pos%4!!
    for which in ["hi", "lo"]:
        c_mhi0 = update_cdf(UNIFORM, 4, 6)  # d0 lit wrote h=4 at match_hi=5, prev>>6=1 -> rate 6!
        # Run 1 d0 was at pos=2 (pos%4=2), Run 2 d0 is at pos=7 (pos%4=3) -> normal_lo is FRESH!
        # Run 1 Match1 was cmd=8 at state 0 (pos=0), Run 2 Match2 is cmd=8 at state(d=2) (fresh state, pos=4)!
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, 64)
            # Match 1: rep0_short len=2 (pos 0..1)
            enc.add_sym(0, 8192); enc.add_sym(10240, 4352); enc.add_sym(0, 1024)
            # Run 1 d=0 (pos=2): 0x44
            enc.add_sym(8192, 8192); enc.add_sym(4 * 1024, 1024); enc.add_sym(4 * 1024, 1024)
            # Run 1 d=1 (pos=3): 0x55 (h=5, l=5) -> mutates d=1 matched_hi & matched_lo!
            enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            # Match 2: fresh c=0 dist=16 len=3 (pos 4..6 -> copies 0x55*3, rep0=16!)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(1 * 1024, 1024)
            enc.add_sym(0, 1024); enc.add_sym(15 * 1024, 1024)
            # Run 2 d=0 (pos=7): 0x44 (h=4 uses c_mhi0, l=4 uses fresh normal_lo at pos%4=3!)
            enc.add_sym(8192, 8192); enc.add_sym(*sym_cf(c_mhi0, 4)); enc.add_sym(4 * 1024, 1024)
            # Run 2 d=1 (pos=8, pos%4=0 != 3!): PROBE hi[0] or lo[0] (with h=5)!
            enc.add_sym(8192, 8192)
            if which == "hi":
                ps = enc.slot; enc.add_sym(100, 1); enc.add_sym(100, 900)
            else:
                enc.add_sym(5 * 1024 + 100, 800); ps = enc.slot; enc.add_sym(100, 1)
            # Finish: rem = 32 - 9 = 23 -> s1=5
            enc.add_sym(0, 4000); enc.add_sym(15500, 100); enc.add_sym(5 * 1024 + 100, 800)
            tail = bytearray(32); struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = decode_raw(enc.finish(), 64)
            if not dec: outs = None; break
            outs.append(struct.unpack_from("<I", dec, 32 + ps * 4)[0])
        f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
        print(f"  d=1 {which}_nib[0] (Run1 pos%4=3 -> Run2 pos%4=0): freq={f} (1008=rate6, 1016=rate7, 1024=diff ctx)")


# ==============================================================================
# PART 2: COMPLETE BLACK-BOX DFA LEARNER FOR RavUpdateState.lut[17][14]
# ==============================================================================
# To execute ANY short sequence of commands from state 0 with 100% exact rANS encoding,
# we only need to simulate our known model (except the unknown state transitions, which we
# learn incrementally via BFS from state 0!).
#
# Wait: how do we know whether a new transition `(s, cmd)` lands in an ALREADY-DISCOVERED
# state `s_existing` vs a BRAND-NEW state?
# SUPER EASY:
# Given a candidate state reached by path `P` (where every prefix of `P` only uses ALREADY-KNOWN
# transitions!):
#   1. First check whether `s(P)` uses `lit_state_count` or `mat_state_count` (and its `lam` value!)
#      by probing `cmd_cdf[s(P)]` at cmd=1 (freq=256 for lit, 4352 for mat!).
#   2. To test if `s(P) == s_k` (for each already-known state `s_k` with path `P_k` of same lit/mat type):
#      We construct a SINGLE block that:
#        a) Runs `P_k` from state 0 -> arrives at `s_k`
#        b) Emits a TAG command at `s_k`: `cmd = 12` (rep0_long, len=18) -> this mutates `cmd_cdf[s_k]`!
#           (Note: we know the exact model state during `P_k` because `P_k` only uses already-known states!)
#        c) Resets back to state 0 by emitting 4 literals (0x55)!
#           (We'll verify right at the start that 4 literals ALWAYS returns to state 0 from any state!)
#        d) Runs `P` from state 0 -> arrives at `s(P)`!
#           (Wait: every state along `P` BEFORE the final transition is already known, so we track
#           EXACT updated CDFs for every step along `P`! What if `P` visits `s_k` along the way?
#           We know `cmd_cdf[s_k]` was mutated by step (b), so our simulator tracks that too!)
#        e) PROBES `cmd_cdf[s(P)]` at `cmd = 12` (or `cmd = 13` if `P` itself used `cmd = 12` at `s_k`)!
#           Actually, even cleaner: ALWAYS tag with `cmd = 15` (`rep3_long`, len=18) and NEVER use
#           `cmd = 15` in BFS tree paths `P_k` (except when testing `cmd = 15` itself, in which case
#           tag with `cmd = 14`!)!
#           If `probe_freq(cmd_tag)` == `501` (mutated!), then `s(P) == s_k`!
#           If `probe_freq(cmd_tag)` == `256` (untouched!), then `s(P) != s_k`!
#
# Wait: let's check if ANY state transition depends on `cmd` within a group:
#   Group A: fresh matches `cmd = 0..6` (7 cmds)
#   Group B: short rep `cmd = 7` (1 cmd)
#   Group C: rep0..3 short `cmd = 8..11` (4 cmds)
#   Group D: rep0..3 long `cmd = 12..15` (4 cmds)
#   Group E: literal `cmd = 16` (1 cmd)
# Let's NOT assume anything about grouping — we will probe EVERY SINGLE ONE of the 17 commands
# (0..5, 7..16; plus verify 6 separately!) from EVERY SINGLE ONE of the 14 states!!

class MiniModel:
    """Exact simulator of all known LZRAVEN CDFs for a dynamically-grown DFA."""

    def __init__(self, trans, is_mat_state, lam_of_state):
        self.trans = trans                # dict (state, cmd) -> next_state
        self.is_mat_state = is_mat_state  # dict state -> bool
        self.lam_of_state = lam_of_state  # dict state -> int (0..4)
        self.reset()

    def reset(self):
        self.state = 0
        self.pos = 0  # relative to RAW512 end (524288 is 0 mod 4!)
        self.reps = [1, 1, 1, 1]
        self.is_match = {}      # (state, pos&3) -> p
        self.cmd_cdf = {}       # state -> cdf
        self.rep_short = [list(UNIFORM) for _ in range(4)]
        self.match_s1 = [[list(UNIFORM) for _ in range(4)] for _ in range(7)]
        self.match_e10 = list(UNIFORM)
        self.match_r2 = [list(UNIFORM) for _ in range(4)]
        self.match_e14 = list(UNIFORM)
        self.rep_s1 = [list(UNIFORM) for _ in range(4)]
        self.rep_e10 = list(UNIFORM)
        self.rep_r2 = [list(UNIFORM) for _ in range(4)]
        self.rep_e14 = list(UNIFORM)
        self.dist_d1 = [list(UNIFORM) for _ in range(7)]
        self.dist_d2 = [list(UNIFORM) for _ in range(7)]
        # Literal CDFs (all uniform initially):
        self.lit_norm_hi = {}   # (prev>>6, pos&3) -> cdf
        self.lit_norm_lo = {}   # (prev>>6, pos&3, hi) -> cdf
        self.lit_mat_hi = {}    # (lam, prev>>6, m_hi) -> cdf
        self.lit_mat_lo = {}    # (lam, m_lo) -> cdf
        self.out = bytearray(RAW512[-256:])  # last 256 bytes of RAW512 (enough for small dists!)

    def _get_im(self, s, ps):
        return self.is_match.get((s, ps), 8192)

    def _upd_im(self, s, ps, bit):
        p = self._get_im(s, ps)
        if bit == 1:
            p += (16384 - p) >> 5
        else:
            p -= p >> 5
        self.is_match[(s, ps)] = p

    def _get_cmd(self, s):
        if s not in self.cmd_cdf:
            self.cmd_cdf[s] = list(MAT_CMD_CDF if self.is_mat_state[s] else LIT_CMD_CDF)
        return self.cmd_cdf[s]

    def _enc_16(self, enc, cdf, sym, rate):
        lo, freq = sym_cf(cdf, sym)
        enc.add_sym(lo, freq)
        cdf[:] = update_cdf(cdf, sym, rate)

    def _enc_ladder(self, enc, s1_arr, e10, r2_arr, e14, v):
        ps = self.pos & 3
        if v <= 9:
            self._enc_16(enc, s1_arr[ps], v, 6)
        elif v <= 25:
            self._enc_16(enc, s1_arr[ps], 10, 6)
            self._enc_16(enc, e10, v - 10, 6)
        elif v <= 73:
            # 16*s1 - 150 <= v -> s1 = (v + 150) // 16 in 11..13
            s1 = (v + 150) // 16
            r2 = (v + 150) % 16
            self._enc_16(enc, s1_arr[ps], s1, 6)
            self._enc_16(enc, r2_arr[ps], r2, 6)
        else:
            raise ValueError(f"v={v} too big for mini helper")

    def emit_step(self, enc, cmd, length=None):
        """Emit one command (cmd 0..15 or 16=literal) with exact rANS freqs and update state."""
        ps = self.pos & 3
        if cmd == 16:
            # Literal 0x55 (Wait: always 0x55, and RAW512[-64:] is 0x55, so prev=0x55 and match=0x55!)
            p = self._get_im(self.state, ps)
            enc.add_sym(p, 16384 - p)
            self._upd_im(self.state, ps, 0)
            prev_b = self.out[-1]
            match_b = self.out[-self.reps[0]]
            lam = self.lam_of_state[self.state]
            b = 0x55
            hi, lo = b >> 4, b & 15
            if lam < 3:
                k_hi = (lam, prev_b >> 6, match_b >> 4)
                cdf_hi = self.lit_mat_hi.setdefault(k_hi, list(UNIFORM))
                self._enc_16(enc, cdf_hi, hi, 6)
                if hi == (match_b >> 4):
                    k_lo = (lam, match_b & 15)
                    cdf_lo = self.lit_mat_lo.setdefault(k_lo, list(UNIFORM))
                    self._enc_16(enc, cdf_lo, lo, 6)
                else:
                    k_lo = (prev_b >> 6, ps, hi)
                    cdf_lo = self.lit_norm_lo.setdefault(k_lo, list(UNIFORM))
                    self._enc_16(enc, cdf_lo, lo, 7)
            else:
                k_hi = (prev_b >> 6, ps)
                cdf_hi = self.lit_norm_hi.setdefault(k_hi, list(UNIFORM))
                self._enc_16(enc, cdf_hi, hi, 7)
                k_lo = (prev_b >> 6, ps, hi)
                cdf_lo = self.lit_norm_lo.setdefault(k_lo, list(UNIFORM))
                self._enc_16(enc, cdf_lo, lo, 7)
            self.out.append(b)
            self.pos += 1
        else:
            p = self._get_im(self.state, ps)
            enc.add_sym(0, p)
            self._upd_im(self.state, ps, 1)
            cdf_cmd = self._get_cmd(self.state)
            self._enc_16(enc, cdf_cmd, cmd, 6)
            if 0 <= cmd <= 6:
                L = length if length is not None else 2
                self._enc_ladder(enc, self.match_s1[cmd], self.match_e10, self.match_r2, self.match_e14, L - 2)
                # Use d1=0, d2=0, bypass=0 (for c=0 dist=1; c=1 dist=257; c=2 dist=4097; c=3 dist=65537)
                self._enc_16(enc, self.dist_d1[cmd], 0, 7)
                self._enc_16(enc, self.dist_d2[cmd], 0, 7)
                if cmd == 0:
                    dist = 1
                else:
                    kk = 4 * cmd
                    enc.add_bypass(0, kk - 2)
                    dist = (4 << (kk + 2)) + 1
                self.reps = [dist, self.reps[0], self.reps[1], self.reps[2]]
                # For RAW512[-64:] = 0x55: if dist==1, copy 0x55; else copy from RAW512!
                for _ in range(L):
                    if dist <= len(self.out):
                        self.out.append(self.out[-dist])
                    else:
                        self.out.append(RAW512[524288 + self.pos - dist])
                    self.pos += 1
            elif cmd == 7:
                dist = self.reps[0]
                self.out.append(self.out[-dist] if dist <= len(self.out) else RAW512[524288 + self.pos - dist])
                self.pos += 1
            elif 8 <= cmd <= 11:
                r = cmd - 8
                L = length if length is not None else 2
                self._enc_16(enc, self.rep_short[ps], L - 2, 6)
                dist = self.reps[r]
                self.reps = [dist] + [self.reps[i] for i in range(4) if i != r]
                for _ in range(L):
                    self.out.append(self.out[-dist] if dist <= len(self.out) else RAW512[524288 + self.pos - dist])
                    self.pos += 1
            elif 12 <= cmd <= 15:
                r = cmd - 12
                L = length if length is not None else 18
                self._enc_ladder(enc, self.rep_s1, self.rep_e10, self.rep_r2, self.rep_e14, L - 18)
                dist = self.reps[r]
                self.reps = [dist] + [self.reps[i] for i in range(4) if i != r]
                for _ in range(L):
                    self.out.append(self.out[-dist] if dist <= len(self.out) else RAW512[524288 + self.pos - dist])
                    self.pos += 1
        self.state = self.trans[(self.state, cmd)]


def learn_dfa():
    print("\n=== 2. Learning complete 14-state, 17-command DFA (RavUpdateState.lut) via black-box oracle ===")
    # Commands we test from every state: 0, 1, 2, 3, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16!
    # (Plus we'll separately check cmd 4 and cmd 5 with 17 MiB raw prefix!)
    # State 0 is initial state: is_mat = False, lam = 4.
    state_paths = {0: []}
    is_mat_state = {0: False}
    lam_of_state = {0: 4}
    trans = {}

    def probe_state_props(path):
        """After executing `path` (all prefixes known, last cmd unknown), measure is_mat and lam!"""
        # 1. Measure is_mat by probing cmd_cdf at v=4400 (cmd=1: freq=256 if lit, 4352 if mat)!
        # Wait: if the state reached by `path` was ALREADY visited along `path`, its cmd_cdf might have
        # adapted slightly (~±50), STILL ~256 vs ~4352 (huge 17x gap)!
        def run_probe_cmd1(tval):
            m = MiniModel(trans, is_mat_state, lam_of_state)
            # Temporarily put dummy target for last step
            enc = RansEncoder(b"\x00" * 32)
            # Compute block length: each step adds known bytes, plus probe cmd=1 len=20 (or 32)!
            # Actually compute exact coded_end AFTER emitting path!
            # We need to know blk_len BEFORE encode_delta! Let's pre-calculate path_len!
            path_len = sum(1 if c in (16, 7) else (18 if c >= 12 else 2) for c in path)
            blk_len = 32 + path_len + 20
            encode_delta(enc, blk_len)
            for c in path[:-1]:
                m.emit_step(enc, c)
            # Last step: emit without advancing m.state!
            trans_saved = trans.get((m.state, path[-1]))
            trans[(m.state, path[-1])] = 0
            m.emit_step(enc, path[-1])
            if trans_saved is None:
                del trans[(m.state, path[-1])]
            else:
                trans[(m.state, path[-1])] = trans_saved
            # Now probe cmd_cdf at v=4500 (cmd=1, len=20 -> s1=10, esc10=8, d1=0, d2=0, bypass(0,2))!
            # Wait: is_match at this state: use (0, 4000) since last use of that slot!
            enc.add_sym(0, 4000)
            ps = enc.slot
            enc.add_sym(4500, 1)  # PROBE cmd=1!
            enc.add_sym(10 * 1024 + 100, 800)  # s1=10
            enc.add_sym(8 * 1024 + 100, 800)   # esc10=8 -> len = 2 + 18 = 20
            enc.add_sym(100, 800); enc.add_sym(100, 800)  # d1=0, d2=0
            enc.add_bypass(0, 2)               # nb=2 for c=1 d1=0
            tail = bytearray(32); struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = decode_raw(enc.finish(), blk_len)
            if not dec:
                return None
            return struct.unpack_from("<I", dec, blk_len - 32 + ps * 4)[0]

        o0 = run_probe_cmd1(0)
        o1 = run_probe_cmd1(1)
        assert o0 is not None and o1 is not None, f"probe_cmd1 failed for path={path}"
        freq1 = (o1 - o0) & 0xFFFFFFFF
        is_mat = (freq1 > 2000)

        # 2. Measure lam: if is_mat -> lam=0!
        # If not is_mat, test whether a literal with hi=5 (== match_hi=5!) uses matched_lo (separate from state 0)
        # OR normal_lo (shared with state 0)! Actually we only need `lam < 3` vs `lam >= 3` for our MiniModel!
        # Wait: even better, we can test exact lam in {0, 1, 2, 3+} by checking how many consecutive literals
        # from this state still use matched_lo (when h=5 == match_hi=5)!
        # If 0 lits use matched_lo -> lam >= 3 (normal)!
        # If 1 lit uses matched_lo (current state uses matched_lo, next doesn't) -> lam == 2!
        # If 2 lits -> lam == 1! If 3 lits -> lam == 0!
        if is_mat:
            lam = 0
        else:
            # Quick test: emit lit0=0x55 at pos=0 (state 0, normal_lo), then run path, then pad to pos%4==0 with
            # wait: simpler! We know if we just check `is_equal` against existing states FIRST, we ONLY need `lam`
            # when we discover a BRAND NEW state! And `MiniModel` only needs `lam < 3` for emitting literals
            # from this state — wait: we can check if a literal right here has rate 6 (matched) or rate 7 (normal),
            # OR check `matched_lo` vs `normal_lo` directly!
            lam = None
        return is_mat, lam

    def states_equal(path_known, known_s, path_cand):
        """Return True iff path_cand lands in the exact same state as known_s (reached by path_known).

        Method:
          1. Run path_known -> arrives at known_s.
          2. Emit TAG = cmd 15 (rep3_long, len=18) -> mutates cmd_cdf[known_s] entry 15 from 256 to 501!
             (Wait: if path_known or path_cand uses cmd 15, use tag_cmd = 14 instead!)
          3. Emit 4 literals (0x55) -> wait: does 4 literals ALWAYS return to state 0?
             Let's be safe and emit 5 literals! Wait: we need trans[(s, 16)] known to emit literals!
             We will ALWAYS learn `cmd = 16` (literal) transitions FIRST in our BFS so every known
             state has a known literal-reset path back to state 0!!
          4. Run path_cand -> arrives at cand_s.
          5. PROBE cmd_cdf[cand_s] at tag_cmd!
             Wait: what if `path_cand` ITSELF visited `known_s` before its last step and emitted `tag_cmd`?
             Impossible because we pick `tag_cmd in {15, 14, 13, 12}` NOT present in `path_known + path_cand`!
             Since `path_known` and `path_cand` are short BFS paths (and we can pick any of 12,13,14,15
             not in path_cand), `tag_cmd` is guaranteed untouched except by step 2!!
        """
        # Pick a tag_cmd in [15, 14, 13, 12] not used in path_known or path_cand!
        used = set(path_known) | set(path_cand)
        tag_cmd = next(c for c in [15, 14, 13, 12] if c not in used)
        # Wait: after step 2 (tag_cmd = rep_long len=18), we are in state `t = trans[(known_s, tag_cmd)]`!
        # Wait: what if `trans[(known_s, tag_cmd)]` is NOT known yet?!
        # EVEN BETTER!! We don't need to emit `tag_cmd` BEFORE `path_cand` —
        # we can put `tag_cmd` on `is_match[known_s][posState]` OR use **a reset-to-0 path that ONLY
        # needs `cmd = 0` + 4 literals**?!
        # WAIT A SECOND!! If we emit **ONE** `tag_cmd` at `known_s`, we land in a match state `M`,
        # AND from ANY match state `M`, emitting **4 literals** ALWAYS lands in `state 0`!
        # Wait: while emitting those 4 literals, we need their exact `is_match` & `lit` CDFs to encode!
        # Since `M` is fresh (or we just emit 4 literals with fresh `is_match=(8192,8192)` and fresh `lit=(5120,1024)`!),
        # wait: if `M` was already visited, `is_match[M][pos%4]` might be adapted — SO JUST USE A DIFFERENT `pos%4`!
        # EVEN CLEANER: DO WE EVEN NEED `known_s` TO TRANSITION VIA `tag_cmd`?!
        # YES! Remember `tag_cmd` is `15` (rep3_long) — just learn `trans[(s, 15)]` and `trans[(s, 16)]` FIRST,
        # OR simply tag **`is_match[known_s][0]`**?!
        # No, tagging `cmd_cdf[known_s]` is way better because `cmd_cdf` is independent of `pos%4`!
        # Let's check: how many literals after ANY match to reach state 0?
        # Look at `RavGetLitLamContext.lut = [4, 3, 3, 2, 1, 2, 1, 2, 1, 0, 0, 0, 0, 0]`:
        # `0 -> 1 -> 2 -> 3 -> 4`: EXACTLY **4 literals** from ANY match state reaches state 0 (`lam=4`)!!
        return None  # replaced below with clean two-phase learner!


if __name__ == "__main__":
    check_d1_d2_d3_literals()
