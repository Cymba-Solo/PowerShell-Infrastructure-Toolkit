"""Monte Carlo of ErrorFinder's FWD+D decision loop, version 4.

ASSUMPTIONS are frozen: they describe computers and people, not the script. FEATURES describe
the script. A feature may only change what its mechanism touches. None of the ASSUMPTIONS is
measured, so results compare designs and do not predict success on real computers.

  python ErrorFinder.MonteCarlo.py [trials]            design rounds, fresh-seed check, stress test
  python ErrorFinder.MonteCarlo.py --vectors N FILE    scenarios replayed by ErrorFinder.Tests.ps1
"""
import json, math, random, sys
from collections import Counter

ASSUMPTIONS = dict(                 # each incident draws its own value from the range
    outside=(.05, .35),             # cause has no signature in the first five rules
    newrule=(.30, .70),             # ... share of those that ten more rules describe
    change=(.10, .40),              # ... share of the remainder that followed a logged change
    logp=(.60, .98),                # a described cause writes its event during one occurrence
    cue=(.50, .95),                 # the person's words match the rule
    decoy=(.05, .50),               # an unrelated rule also has an event (first five rules)
    err=(10, 400),                  # error in the person's incident time, seconds
    sens=(.70, .97),                # a person's check supports the true cause
    spec=(.70, .97),                # a person's check rejects a false cause
    inc=(.02, .25),                 # a check is inconclusive
    auto=(.30, .80),                # share of misses left when the script shows the decisive field
    fix=(.50, .95),                 # the first fix for the true cause works
    refix=(.40, .90),               # a later, different fix works, as a share of the first
    fp=(.00, .40),                  # symptom stays away by luck after one usual gap
    corr=(.00, .80),                # a repeat gives the same answer as before
    recur=(.50, .95),               # the symptom can be caught again when asked
    past=(.20, .70),                # the person knows 1 to 3 earlier times it happened (added for cycle 7)
    alt=(.30, .70))                 # a different check keeps this share of the repeat bias (added after
                                    # round 11, before seeing its effect, because round 12 needs it)
TIMED = .70                         # an incident time is supplied
WARNING = {"DNS": 1.0, "Storage": .5}   # share of this rule's evidence logged only as warnings
WINDOW = {"Restart": 1800}
BASE = ["Restart", "Storage", "DNS", "Service start", "Application crash"]
MORE = ["Hardware error", "Memory exhaustion", "Display driver", "Application hang", "Service crash",
        "Network address", "Domain sign-in", "User profile", "Windows Update", "Missing component"]


class Loop:
    """One case. cands: dicts h (cause), t (tier), d (seconds or None), r (rank), n (occurrences seen at).
    Evidence kinds: D first check, C second check, T tie-break. R is a retest."""
    def __init__(self, cands, required=2, setbacks=3, fixes=5, resume=0, retry=1, tie=1, both=1):
        self.required, self.setbacks, self.fixes = required, setbacks, fixes
        self.resume, self.retry, self.tie, self.both = resume, retry, tie, both
        self.c = [self.fresh(x) for x in cands]
        self.next()

    @staticmethod
    def fresh(x, re=0):     # k setbacks, f failed fixes, o supports, a against, i unclear retests, re reopened
        return dict(x, s="Open", k=0, f=0, o=0, a=0, i=0, re=re)

    def next(self):                                     # Will
        live = [x for x in self.c if x["s"] in ("Open", "Setback")]
        if not live:
            self.check, self.decision = None, "GATHER_MORE" if any(x["s"] == "Unresolved" for x in self.c) else "DEFER"
            return
        x = min(live, key=lambda x: (x["k"], x["t"], -x.get("n", 1), math.inf if x["d"] is None else x["d"], -x["r"], x["h"]))
        self.check, self.decision = (x, "DCT"[x["o"] + x["a"]], 0), "GATHER_MORE"

    def record(self, o):                                # Faith records, Discernment sorts
        x, kind, n = self.check
        if o == "P":
            if n < self.required: self.check = (x, "R", n + 1)
            else: x["s"], self.decision, self.check = "Confirmed", "COMMIT", None
        elif o == "O":
            x["o"] += 1
            self.check = (x, "R", 1) if x["o"] >= 2 else (x, "DCT"[x["o"] + x["a"]], 0)
        elif o == "A":
            x["a"] += 1
            spare = self.tie and (x["o"] == 1 or self.both) and x["a"] < 2
            if spare: self.check = (x, "DCT"[x["o"] + x["a"]], 0)
            else: x["s"] = "RuledOut"; self.next()
        elif o == "F" and x["f"] + 1 < self.fixes:
            x["f"] += 1; self.check = (x, "R", 1)       # cause supported twice: try a different fix
        elif o == "I" and kind == "R" and self.retry and x["i"] < 2:
            x["i"] += 1                                 # unclear retest: repeat the same retest
        else:
            x["k"] += 1
            if kind == "R" or not self.resume: x["o"] = x["a"] = x["i"] = 0
            x["s"] = "Unresolved" if x["k"] >= self.setbacks else "Setback"
            self.next()

    def merge(self, found, reopen, requeue=0):          # a later collection
        names = {x["h"] for x in found}
        for new in found:
            old = next((x for x in self.c if x["h"] == new["h"]), None)
            if old is None: self.c.append(self.fresh(new))
            elif old["s"] in ("RuledOut", "Unresolved") and old["re"] < reopen: self.c[self.c.index(old)] = self.fresh(new, old["re"] + 1)
        for x in self.c if requeue else ():             # it happened again, so undecided causes get another turn
            if x["h"] not in names and x["s"] == "Unresolved" and x["re"] < reopen: x.update(self.fresh(x, x["re"] + 1))
        self.next()


def world(r, A):
    w = {k: r.uniform(*v) for k, v in A.items()}
    u = r.random()
    if u >= w["outside"]: w["cause"], w["kind"] = r.choice(BASE), "base"
    elif r.random() < w["newrule"]: w["cause"], w["kind"] = r.choice(MORE), "more"
    elif r.random() < w["change"]: w["cause"], w["kind"] = "Recent change", "change"
    else: w["cause"], w["kind"] = None, "none"
    w["timed"] = r.random() < TIMED
    w["level"] = r.random() < WARNING.get(w["cause"], 0)     # True: this cause logs warnings only
    w["logs"] = None
    return w


def collect(r, w, F, again):
    """One occurrence of the symptom, as the script would see it."""
    c, timed, times = [], w["timed"] or again, 1
    if F["past"] and not again and r.random() < w["past"]: times, timed = 1 + r.randrange(1, 4), True
    seen_at = 0
    for _ in range(times):
        if w["logs"] is None or r.random() >= w["corr"]: w["logs"] = r.random() < w["logp"]
        seen_at += w["logs"]
    names = BASE + (MORE if F["rules"] else [])
    for name in names + (["Recent change"] if F["changes"] else []):
        true = name == w["cause"]
        if true:
            if not seen_at or (w["level"] and not F["warnings"]): continue
        else:
            odds = w["decoy"] * (1 if name in BASE else 1 / 3)
            hits = sum(r.random() < odds for _ in range(times))
            if not hits: continue
        if true: hits = seen_at
        if not true and not F["warnings"] and r.random() < WARNING.get(name, 0): continue
        fits = r.random() < (w["cue"] if true else .25)
        err = 30 if again else w["err"]                 # a watched reproduction has a known time
        d = abs(err * (r.random() + r.random() + r.random() - 1.5)) if true else r.uniform(0, 2400)
        if name == "Recent change": t, d = 3, (None if not timed else 0.0)
        else:
            if (d > WINDOW.get(name, 300)) if timed else not fits: continue
            t, d = 1 if fits else 2, round(d, 1) if timed else None
        c.append(dict(h=name, t=t, d=d, r=round(r.uniform(20, 70), 1), n=hits if F["count"] else 1))
    return c


def play(w, seed, F):
    r, seen, works, steps = random.Random(seed), {}, {}, 0
    w = dict(w)

    def person(x, kind):
        true = x["h"] == w["cause"]
        if r.random() < (w["inc"] / 2 if kind == "R" else w["inc"]): return "I"
        key = (x["h"], kind)
        if kind == "R":
            fix = (x["h"], x["f"])
            if fix not in works: works[fix] = true and r.random() < w["fix"] * (1 if x["f"] == 0 else w["refix"])
            if works[fix]: x["won"] = True; return "P"
            x["won"] = False; key += (x["f"],)
        bias = w["corr"] * (w["alt"] if F["alternate"] and kind != "R" else 1)
        if kind == "T" and (x["h"], "D") in seen and key not in seen: seen[key] = seen[(x["h"], "D")]
        v = seen[key] if key in seen and r.random() < bias else r.random()
        seen.setdefault(key, v)
        if kind == "R": return "P" if v < (w["fp"] ** 3 if F["wait"] else w["fp"]) else "F"
        miss = (1 - w["sens"]) * (w["auto"] if F["facts"] and kind == "D" else 1)
        return "O" if v < (1 - miss if true else 1 - w["spec"]) else "A"

    case, empty = Loop(collect(r, w, F, False), 2, F["setbacks"], F["fixes"], F["resume"], F["retry"], F["tie"], F["both"]), 0
    for round_ in range(F["rounds"] + 1):
        if round_:
            steps += 1
            if r.random() >= w["recur"]: continue
            found = collect(r, w, F, True)
            empty = 0 if found else empty + 1
            case.merge(found, F["reopen"], F["requeue"])
            if F["stop"] and empty >= F["stop"]: return "open", steps
        while case.check:
            case.record(person(case.check[0], case.check[1])); steps += 1
            assert steps < 2000, "loop did not end"
        if case.decision == "COMMIT":
            won = next(x for x in case.c if x["s"] == "Confirmed")
            return ("right" if won.get("won") and won["h"] == w["cause"] else "wrong"), steps
    return "open", steps


BEFORE = dict(warnings=1, rules=1, changes=1, facts=1, wait=1, alternate=1, setbacks=3, fixes=4, rounds=6, reopen=3,
              resume=0, retry=0, tie=0, both=0, requeue=0, past=0, count=0, stop=0)
CYCLES = [("1 unclear retest repeats that retest", dict(retry=1)), ("2 unclear check resumes, not restarts", dict(resume=1)),
          ("3 tie-break if checks disagree", dict(tie=1)), ("4 one 'absent' never rules out alone", dict(both=1)),
          ("5 recurrence requeues undecided causes", dict(requeue=1)), ("6 five fixes per cause", dict(fixes=5)),
          ("7 read earlier known occurrences", dict(past=1)), ("8 causes seen each time go first", dict(count=1)),
          ("9 stop after 3 empty recollections", dict(stop=3)), ("10 recollect x8, reopen 5 times", dict(rounds=8, reopen=5))]


def score(F, trials, tag, A=ASSUMPTIONS):
    n, steps, kinds, right = Counter(), [], Counter(), Counter()
    for i in range(trials):
        w = world(random.Random(f"{tag}w{i}"), A)
        o, k = play(w, f"{tag}p{i}", F)
        n[o] += 1; steps.append(k); kinds[w["kind"]] += 1; right[w["kind"]] += o == "right"
    steps.sort(); closed = n["right"] + n["wrong"]
    return dict(right=n["right"] / trials, wrong=n["wrong"] / max(1, closed), open=n["open"] / trials, mean=sum(steps) / trials,
                p95=steps[int(.95 * trials)], kinds={k: (kinds[k] / trials, right[k] / kinds[k]) for k in kinds})


def narrow(side):                   # worst or best third of every range at once
    bad_high = {"outside", "decoy", "err", "inc", "auto", "fp", "corr", "alt"}
    return {k: ((b - (b - a) / 3, b) if (k in bad_high) == (side == "worst") else (a, a + (b - a) / 3)) for k, (a, b) in ASSUMPTIONS.items()}


def keep(old, new):
    """Rule fixed before the cycles ran."""
    gain = new["right"] - old["right"]
    return new["wrong"] <= .01 and (gain >= .005 or (gain >= -.002 and new["mean"] <= .95 * old["mean"]))


def main(trials):
    F = dict(BEFORE); now = score(F, trials, "tune")
    print(f"{'cycle':42}{'right':>8}{'wrong/closed':>14}{'open':>8}{'checks':>8}{'95%':>5}")
    show = lambda n, s, v="": print(f"{n:42}{s['right']:8.1%}{s['wrong']:14.2%}{s['open']:8.1%}{s['mean']:8.1f}{s['p95']:5d}  {v}")
    show("before these cycles", now)
    for name, change in CYCLES:
        new = score(dict(F, **change), trials, "tune"); good = keep(now, new); show(name, new, "KEPT" if good else "dropped")
        if good: F.update(change); now = new
    for tag in ("new1", "new2", "new3", "new4"):
        show(f"before, fresh {tag}", score(BEFORE, trials, tag)); s = score(F, trials, tag); show(f"after, fresh {tag}", s)
    print("by kind of cause (share, right):", {k: f"{a:.0%}, {b:.0%}" for k, (a, b) in sorted(s["kinds"].items())})
    for side in ("worst", "best"): show(f"after, every assumption in {side} third", score(F, trials, side, narrow(side)))
    for n in range(0, F["rounds"] + 1): show(f"after, {n} recollections", score(dict(F, rounds=n), trials // 2, "n"))
    show("after, retests not timed", score(dict(F, wait=0), trials // 2, "n"))
    print({k: v for k, v in F.items()})


def vectors(count, path):
    out, r, names = [], random.Random(20261215), BASE + MORE
    while len(out) < count:
        c = [dict(h=n, t=r.choice((1, 1, 2, 3)), d=None if r.random() < .2 else round(r.uniform(0, 300 if r.random() < .5 else 90), 1), r=r.choice((20, 30, 45.5, 60)))
             for n in r.sample(names, r.randint(1, 5))]
        case, o, e = Loop(c), "", []
        while case.check and len(o) < 60:
            x, kind, n = case.check
            a = r.choice("PPFFI" if kind == "R" else "OOOAI"); o += a; e.append(f"{x['h']}:{kind}{n or ''}"); case.record(a)
        out.append(dict(c=c, o=o, e=f"{' '.join(e)} = {case.decision}"))
    with open(path, "w", newline="\n") as f: json.dump(dict(Count=count, RetestsRequired=2, Scenarios=out), f, separators=(",", ":"))
    print(f"{count} scenarios, {sum(len(v['o']) for v in out)} steps, longest {max(len(v['o']) for v in out)},",
          {k: sum(v["e"].endswith(k) for v in out) for k in ("COMMIT", "GATHER_MORE", "DEFER")})


if __name__ == "__main__":
    a = sys.argv[1:]
    if "--vectors" in a: vectors(int(a[a.index("--vectors") + 1]), a[a.index("--vectors") + 2])
    else: main(int(a[0]) if a else 40000)
