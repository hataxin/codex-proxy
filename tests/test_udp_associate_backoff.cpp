#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>

#include "transport/NetPrimitives.hpp"

int main() {
    codex_proxy::net::UdpBackoffGate gate(60000);

    assert(!gate.IsCoolingDown(1000));
    assert(gate.NoteFailure(1000));
    assert(gate.IsCoolingDown(1000));
    assert(gate.IsCoolingDown(60999));

    assert(!gate.NoteFailure(30000));
    assert(gate.IsCoolingDown(89999));

    assert(!gate.IsCoolingDown(90000));
    assert(gate.NoteFailure(90000));

    gate.NoteSuccess();
    assert(!gate.IsCoolingDown(90001));
    assert(gate.NoteFailure(90002));
    return 0;
}
