"""Independent bit-vector and integer models. Run with python + z3-solver.
The proof boundary and corresponding C++ checks are described in docs/VERIFICATION.md.
"""
import z3 as z


def prove(label, premises, claim):
    s = z.Solver()
    s.set(timeout=15000)
    s.add(*premises, z.Not(claim))
    answer = s.check()
    if answer != z.unsat:
        raise AssertionError((label, answer, s.model() if answer == z.sat else s.reason_unknown()))
    print("UNSAT", label)


def counterexample(label, premises, claim, variables):
    s = z.Solver()
    s.add(*premises, z.Not(claim))
    if s.check() != z.sat:
        raise AssertionError(label)
    m = s.model()
    print("SAT  ", label, ", ".join(f"{v}={m.eval(v)}" for v in variables))


def prefixes():
    for width in (32, 128):
        a, b = z.BitVecs("address candidate", width)
        claims = []
        for bits in range(width + 1):
            hostbits = width - bits
            mask = z.BitVecVal(((1 << bits) - 1) << hostbits, width)
            network = a & mask
            if width == 32:
                matches = (b & mask) == network
            else:
                # Model MatchesPrefixV6's full bytes and one masked byte.
                whole, tail = divmod(bits, 8)
                equal = [z.Extract(127-8*i, 120-8*i, b) == z.Extract(127-8*i, 120-8*i, network)
                         for i in range(whole)]
                if tail:
                    partial = z.BitVecVal(255 << (8 - tail), 8)
                    start = 120 - 8*whole
                    equal.append(z.Extract(start+7, start, b) & partial ==
                                 z.Extract(start+7, start, network) & partial)
                matches = z.And(*equal)
            claims.append(z.And((network & mask) == network,
                                matches == (z.LShR(a, hostbits) == z.LShR(b, hostbits))))
        prove(f"CIDR/{width} all {width+1} prefix lengths", [], z.And(*claims))


def routes():
    # One inductive step over an arbitrary prefix of the priority-ordered rules.
    # The sentinel N stands for no eligible match. Eligibility includes port and protocol.
    n, i, e, r, first = z.Ints("N rank exact residual first")
    eligible, exact, other = z.Bools("eligible exact_hit other_hit")
    minimum = lambda a, b: z.If(a < b, a, b)
    step = lambda prior, hit: z.If(z.And(eligible, hit), minimum(prior, i), prior)
    prove("rule index base", [n >= 0], minimum(n, n) == n)
    prove("rule index induction", [i >= 0, i < n, e >= 0, e <= n, r >= 0, r <= n,
                                   first == minimum(e, r)],
          step(first, z.Or(exact, other)) == minimum(step(e, exact), step(r, other)))
    prove("early exit after exact hit", [0 <= e, e <= i, i < n], minimum(e, i) == e)
    lo, hi, p = z.BitVecs("lo hi port", 16)
    ordered = z.If(z.ULE(lo, hi), z.And(z.ULE(lo, p), z.ULE(p, hi)),
                   z.And(z.ULE(hi, p), z.ULE(p, lo)))
    prove("port interval normalization", [], ordered == z.Or(
        z.And(z.ULE(lo, p), z.ULE(p, hi)), z.And(z.ULE(hi, p), z.ULE(p, lo))))


def wire():
    port = z.BitVec("port", 16)
    prove("network byte order", [], z.Concat(z.Extract(15, 8, port), z.Extract(7, 0, port)) == port)
    length, payload, frame = z.Ints("domain_bytes payload frame")
    valid = [1 <= length, length <= 255, payload >= 0, frame == 7 + length + payload]
    counterexample("old UDP minimum of 10", valid + [payload == 0], frame >= 10, [length, frame])
    for label, header, constraints in (("IPv4", 10, []), ("IPv6", 22, []),
                                       ("domain", 7+length, [1 <= length, length <= 255])):
        prove("UDP bounds + payload length " + label,
              constraints + [payload >= 0, frame == header + payload],
              z.And(4 <= header, header <= 262, frame >= header, frame-header == payload))
    # The stream has a single reader. p is the first delimiter start in visible data.
    done, peek, marker, p, cap, read = z.Ints("done peek marker start cap read")
    bounds = [done >= 0, peek > 0, done+peek <= cap, marker >= 1, p >= 0,
              p+marker > done, p+marker <= done+peek]
    take = p + marker - done
    prove("delimiter overlap and no overread", bounds + [1 <= read, read <= take],
          z.And(p >= z.If(done >= marker, done-marker+1, 0), take > 0, take <= peek,
                done < done+read, done+read <= p+marker, done+read <= cap,
                (read == take) == (done+read == p+marker)))
    prove("no delimiter progress", [done >= 0, done+peek <= cap, 0 < read, read <= peek],
          z.And(done < done+read, done+read <= cap))


def connect():
    # State transitions for a valid non-loopback endpoint. The two first
    # return values of a socket query represent stream and datagram.
    enabled, bypass, local, direct, dns, permitted = z.Bools("enabled bypass local direct dns permitted")
    kind, disposition = z.Ints("socket_type udp_disposition")
    # 0 stays on the TCP path, 1 goes direct, 2 goes to the UDP relay, 3 is blocked.
    old_udp = z.If(disposition == 2, z.If(bypass, 1, 3), z.If(disposition == 1, 2, 1))
    old = z.If(z.And(enabled, kind != 0), z.If(kind == 1, old_udp, 1), 0)
    udp = z.And(enabled, kind == 1)
    merged = z.If(z.And(udp, disposition == 1), 2,
                  z.If(z.And(udp, disposition == 2, z.Not(bypass)), 3,
                       z.If(z.And(enabled, kind != 0), 1, 0)))
    prove("shared connect UDP classification", [], old == merged)
    # TCP codes 0 = original destination, 1 = re-resolve, 2 = upstream.
    legacy = z.If(local, 0, z.If(direct, 1, z.If(z.Not(enabled), 0,
                  z.If(dns, 1, z.If(permitted, 2, 1)))))
    upstream = z.And(enabled, z.Not(local), z.Not(direct), z.Not(dns), permitted)
    resolve = z.And(z.Not(local), z.Or(direct, z.And(enabled, z.Or(dns, z.Not(permitted)))))
    prove("TCP direct resolution vs upstream", [],
          z.And((legacy == 2) == upstream, (legacy == 1) == resolve, z.Not(z.And(resolve, upstream))))
    name_len, addr_type = z.Ints("name_len addr_type")
    n = z.If(addr_type == 1, 4, z.If(addr_type == 4, 16, name_len))
    prove("SOCKS5 bound address and port fit", [name_len >= 0, name_len <= 255,
          z.Or(addr_type == 1, addr_type == 3, addr_type == 4)], z.And(n >= 0, n + 2 <= 257))
    err, after_log = z.Ints("winsock_error logger_last_error")
    counterexample("unrestored socket error", [err == 10051, after_log == 183], err == after_log, [err, after_log])


def timers():
    then, elapsed, cooldown = z.BitVecs("then elapsed cooldown", 64)
    now, until = then + elapsed, then + cooldown
    old = z.And(until != 0, z.ULT(now, until))
    counterexample("old tick deadline wrap", [cooldown == 10, elapsed == 1],
                   old == z.ULT(elapsed, cooldown), [then, elapsed, cooldown])
    prove("elapsed ticks modulo 2^64", [],
          z.ULT(now-then, cooldown) == z.ULT(elapsed, cooldown))
    mask = z.BitVec("mask", 32)
    counterexample("old /0 pool capacity", [mask == 0], (~mask + 1) != 0, [mask])
    capacity = (1 << 32) - z.ZeroExt(32, mask)
    prove("64-bit capacity", [], z.And(z.ZeroExt(32, ~mask) + 1 == capacity, z.UGT(capacity, 0)))
    next_index, age = z.BitVecs("next_index age", 32)
    slot = z.URem(next_index - 1 - age, 4096)
    prove("shared ring index including counter wrap", [z.ULT(age, 4096)],
          z.And(z.ULT(slot, 4096), z.URem(slot + 1 + age, 4096) == z.URem(next_index, 4096)))
    x, y, usable = z.Ints("index_a index_b usable")
    counterexample("old per-process first slot", [x == 0, y == 0, usable == 4094],
                   1 + x % usable != 1 + y % usable, [x, y, usable])
    prove("address allocation before reuse", [0 <= x, x < y, y < usable, usable <= 2**32-2],
          z.And(1 <= 1+x%usable, 1+x%usable < 1+y%usable, 1+y%usable <= usable))
    prove("cache expiry at first possible reuse", [0 <= x, x <= y, y < 2**32, 2 <= usable],
          (y-x >= usable) == (y >= x+usable))
    counterexample("unconditional uniqueness after exhaustion", [x == 0, y == 2, usable == 2],
                   1 + x % usable != 1 + y % usable, [x, y, usable])
    a, b, c = z.Ints("connect send receive")
    limit = (1 << 31) - 1
    total = a + b + c
    budget = z.If(total <= limit, total, limit)
    prove("timeout sum and clamp", [v >= 1 for v in (a,b,c)] + [v <= limit for v in (a,b,c)],
          z.And(total < 2**63, budget > 0, budget <= limit, budget <= total))


if __name__ == "__main__":
    print("Z3", z.get_version_string())
    prefixes()
    routes()
    wire()
    connect()
    timers()
