// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs
//
// rdma-buffer-coordinator: the multiprocess authority coordinator. It serves a
// framed-TCP protocol, assigns fresh WorkerBootIds, spawns real worker OS
// processes, coordinates a bounded register/access sequence, kills a worker as
// a real OS process, restarts it fresh, and prints an explicit proof of every
// stale-authority class being rejected.

#define _CRT_SECURE_NO_WARNINGS
#include "rdmabuffer/codec.hpp"
#include "rdmabuffer/protocol.hpp"
#include "rdmabuffer/rdmabuffer.hpp"

#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#define RDB_SOCKET SOCKET
#define RDB_INVALID INVALID_SOCKET
#define RDB_CLOSESOCK closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#define RDB_SOCKET int
#define RDB_INVALID (-1)
#define RDB_CLOSESOCK(c) ::close(c)
#endif

using namespace rdmabuffer;

namespace {
int g_success = 0;
int g_failure = 0;
FILE* g_proof = nullptr;
void PROOF(bool ok, const std::string& line) {
    if (ok) { ++g_success; }
    else { ++g_failure; }
    const std::string text = (ok ? std::string("PROOF-PASS ") : std::string("PROOF-FAIL ")) + line + "\n";
    std::fputs(text.c_str(), stdout);
    if (g_proof) std::fputs(text.c_str(), g_proof);
    std::fflush(stdout);
    if (g_proof) std::fflush(g_proof);
} 

AuthoritySnapshot snapshot(CoordinatorEpoch epoch, WorkerBootId boot) {
    AuthoritySnapshot s;
    s.coordinator_epoch = epoch; s.worker_boot = boot;
    s.worker = WorkerId(1); s.owner = OwnerId(1);
    s.owner_generation = OwnerGeneration(1); s.worker_generation = WorkerGeneration(1);
    s.policy_generation = PolicyGeneration(1);
    s.backend_generation = BackendGeneration(1);
    s.transport_generation = TransportGeneration(1); s.nic_generation = NicGeneration(1);
    s.node = NodeId(1); s.process = ProcessId(1);
    s.provenance = Provenance::SYNTHETIC;
    return s;
}
AuthorityEnvelope envelope(const AuthoritySnapshot& s) {
    AuthorityEnvelope e;
    e.coordinator_epoch = s.coordinator_epoch; e.worker_boot = s.worker_boot;
    e.owner = s.owner; e.owner_generation = s.owner_generation; e.worker_generation = s.worker_generation;
    e.node = s.node; e.process = s.process;
    return e;
}
AuthorityEnvelope envelope_epoch_boot(const AuthoritySnapshot& s, std::uint64_t boot) {
    AuthorityEnvelope e = envelope(s); e.worker_boot = WorkerBootId(boot); return e;
}

bool send_all(RDB_SOCKET s, const std::uint8_t* p, int n) {
    int sent = 0; while (sent < n) { int r = ::send(s, reinterpret_cast<const char*>(p + sent), n - sent, 0); if (r <= 0) return false; sent += r; }
    return true;
}
bool send_frame(RDB_SOCKET s, protocol::MessageKind k, std::uint64_t seq, std::span<const std::uint8_t> payload) {
    auto f = protocol::encode_frame(k, seq, payload); return !f.empty() && send_all(s, f.data(), static_cast<int>(f.size()));
}
bool recv_all(RDB_SOCKET s, std::uint8_t* p, int n) {
    int got = 0; while (got < n) { int r = ::recv(s, reinterpret_cast<char*>(p + got), n - got, 0); if (r <= 0) return false; got += r; }
    return true;
}
bool recv_frame(RDB_SOCKET s, protocol::Frame& f, std::string& err) {
    std::vector<std::uint8_t> hdr(protocol::header_size);
    if (!recv_all(s, hdr.data(), static_cast<int>(protocol::header_size))) { err = "eof"; return false; }
    std::uint32_t magic = 0, ver = 0, kindu = 0; std::uint64_t seq = 0, len = 0; std::size_t p = 0;
    auto g32 = [&](std::uint32_t& x){ x = 0; for (int i = 0; i < 4; ++i) x |= (std::uint32_t)hdr[p++] << (8 * i); };
    auto g64 = [&](std::uint64_t& x){ x = 0; for (int i = 0; i < 8; ++i) x |= (std::uint64_t)hdr[p++] << (8 * i); };
    g32(magic); g32(ver); g32(kindu); g64(seq); g64(len);
    if (magic != protocol::frame_magic || ver != protocol::frame_version || len > protocol::max_payload) { err = "badheader"; return false; }
    std::vector<std::uint8_t> body(len), trailer(4);
    if (!recv_all(s, body.data(), static_cast<int>(len)) || !recv_all(s, trailer.data(), 4)) { err = "eof"; return false; }
    std::vector<std::uint8_t> frame = hdr; frame.insert(frame.end(), body.begin(), body.end()); frame.insert(frame.end(), trailer.begin(), trailer.end());
    std::size_t consumed = 0;
    return protocol::decode_frame(frame, f, consumed, err);
}

// A worker process this coordinator started. Whatever way the coordinator ends,
// a worker that is still running ends with it.
class Worker {
public:
    Worker() = default;
    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;
#ifdef _WIN32
    ~Worker() {
        if (process_ == nullptr) return;
        if (!exited()) TerminateProcess(process_, 1);
        CloseHandle(process_);
    }
    bool started() const { return process_ != nullptr; }
    bool exited() const { return process_ != nullptr && WaitForSingleObject(process_, 0) == WAIT_OBJECT_0; }
    unsigned long wait_exit() {
        DWORD code = 0;
        WaitForSingleObject(process_, INFINITE);
        GetExitCodeProcess(process_, &code);
        return code;
    }
    bool kill(unsigned code) { return TerminateProcess(process_, code) != 0; }

    bool spawn(const std::string& exe, const std::string& host, const std::string& port,
               const std::string& role, const std::string& extra) {
        std::string cmd = "\"" + exe + "\" " + host + " " + port + " " + role;
        if (!extra.empty()) cmd += " " + extra;
        STARTUPINFOA si{}; si.cb = sizeof(si);
        // Redirect the worker's std handles to NUL so a long-lived worker never
        // holds the coordinator/test stdout pipe open (which would block readers).
        HANDLE nulHandle = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (nulHandle != INVALID_HANDLE_VALUE) {
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
            si.hStdOutput = nulHandle;
            si.hStdError = nulHandle;
        }
        PROCESS_INFORMATION pi{};
        std::vector<char> cl(cmd.begin(), cmd.end()); cl.push_back('\0');
        const BOOL ok = CreateProcessA(nullptr, cl.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);
        const unsigned long code = GetLastError();
        if (nulHandle != INVALID_HANDLE_VALUE) CloseHandle(nulHandle);
        if (!ok) {
            std::printf("coordinator: spawn worker failed err=%lu\n", code);
            return false;
        }
        CloseHandle(pi.hThread);
        process_ = pi.hProcess;
        return true;
    }

private:
    HANDLE process_{nullptr};
#else
    // The scenario needs process control that is only implemented on Windows.
    bool started() const { return false; }
    bool exited() const { return false; }
    unsigned long wait_exit() { return 1; }
    bool kill(unsigned) { return false; }
    bool spawn(const std::string&, const std::string&, const std::string&, const std::string&, const std::string&) {
        std::printf("coordinator: --scenario is only implemented on Windows\n");
        return false;
    }
#endif
};

struct Connection {
    RDB_SOCKET s{RDB_INVALID};
    Connection() = default;
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    ~Connection() { close(); }
    void close() { if (s != RDB_INVALID) { RDB_CLOSESOCK(s); s = RDB_INVALID; } }
};

// Waits for the next worker to connect. A worker that was started here and
// ended without connecting is an error, not a reason to wait forever.
bool accept_worker(RDB_SOCKET listener, const Worker& worker, Connection& c) {
    for (;;) {
        const bool gone = worker.exited(); // before looking, so a last connection is still seen.
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(listener, &ready);
        timeval step{};
        step.tv_usec = 100000;
        const int n = ::select(static_cast<int>(listener) + 1, &ready, nullptr, nullptr, &step);
        if (n > 0) { c.s = ::accept(listener, nullptr, nullptr); return c.s != RDB_INVALID; }
        if (n < 0 || gone) return false;
    }
}

bool greet(const Connection& c, std::uint64_t boot, std::uint64_t epoch, std::uint64_t seq, std::string& err) {
    protocol::Frame f;
    std::string role;
    if (!recv_frame(c.s, f, err)) return false;
    if (f.kind != protocol::MessageKind::HELLO || !wire::decode_hello(f.payload, role)) { err = "not a HELLO"; return false; }
    if (!send_frame(c.s, protocol::MessageKind::HELLO_ACK, seq, wire::encode_hello_ack(boot, epoch, 1))) { err = "send"; return false; }
    return true;
}

struct Options {
    int port{39121};
    std::string worker_exe{"rdma-buffer-worker"};
    std::string proof_path;
    bool scenario{false};
};

bool parse_options(int argc, char** argv, Options& o) {
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--scenario") { o.scenario = true; continue; }
        if (i + 1 >= argc) return false;
        const std::string v = argv[++i];
        if (a == "--port") {
            // 0 lets the system choose; the chosen port is reported.
            const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), o.port);
            if (ec != std::errc{} || end != v.data() + v.size() || o.port < 0 || o.port > 65535) return false;
        }
        else if (a == "--worker") o.worker_exe = v;
        else if (a == "--proof") o.proof_path = v;
        else return false;
    }
    return true;
}

// Registers the buffer the connected worker asks for, in the domain and at the
// backend it names, and answers it.
bool serve_register(const Connection& c, Rdmabuffer& rt, BackendId default_backend, const AuthoritySnapshot& s,
                    std::uint64_t seq, RegisterResult& rr, RegistrationRecord& rec, std::string& err) {
    protocol::Frame f;
    if (!recv_frame(c.s, f, err)) return false;
    BufferDescriptor d; std::uint64_t domid = 0, backendid = 0;
    if (f.kind != protocol::MessageKind::REGISTER_BUFFER || !wire::decode_register(f.payload, d, domid, backendid)) {
        err = "not a valid REGISTER_BUFFER";
        return false;
    }
    if (rt.create_buffer(d).is_valid()) {
        rr = rt.register_buffer(d, backendid == 0 ? default_backend : BackendId(backendid),
                                ProtectionDomainId(domid), envelope(s));
    } else {
        rr.explanation = "buffer id and generation are already in use";
    }
    if (rr.ok && !rt.get_registration(rr.registration, rec)) { err = "registration vanished"; return false; }
    if (!send_frame(c.s, protocol::MessageKind::REGISTER_BUFFER_ACK, seq,
                    wire::encode_register_ack(rr.ok, rr.registration.value(),
                                              rec.remote_key.key_generation.value(), rr.explanation))) {
        err = "send";
        return false;
    }
    return true;
}

RemoteAccessRequest access_to(const RegistrationRecord& rec, const AuthorityEnvelope& e) {
    RemoteAccessRequest q;
    q.source_registration = rec.id; q.offset = 0; q.length = 4;
    q.kind = OperationKind::WRITE; q.required_rights = access_mask(AccessRight::REMOTE_WRITE);
    q.expected_buffer_generation = rec.buffer_generation;
    q.expected_registration_generation = rec.registration_generation;
    q.expected_remote_key_generation = rec.remote_key.key_generation;
    q.authority = e; q.domain = rec.domain_id; q.backend = rec.backend;
    q.node = e.node; q.process = e.process;
    return q;
}

int stop(const std::string& what, const std::string& err = "") {
    std::printf("coordinator: %s%s%s\n", what.c_str(), err.empty() ? "" : ": ", err.c_str());
    std::fflush(stdout);
    return 1;
}

int run(const Options& o, RDB_SOCKET listener, int port) {
    std::printf("COORDINATOR LISTENING port=%d worker=%s\n", port, o.worker_exe.c_str());
    std::fflush(stdout);

    Rdmabuffer rt;
    auto syn = std::make_shared<SyntheticBackend>(424242);
    rt.add_backend(syn);
    const AuthoritySnapshot snap = snapshot(CoordinatorEpoch(1), WorkerBootId(1));
    rt.set_authority(snap);
    const ProtectionDomainId dom = rt.create_protection_domain(NodeId(1), ProcessId(1));

    const std::string host = "127.0.0.1";
    const std::string portstr = std::to_string(port);
    std::uint64_t next_boot = 2;
    const std::uint64_t bootA = snap.worker_boot.value();
    std::string err;

    // Worker A: connect, boot 1, register buffer id=1 gen=1.
    Worker workerA;
    Connection connA;
    RegisterResult regA;
    RegistrationRecord recA;
    if (o.scenario && !workerA.spawn(o.worker_exe, host, portstr, "register-hold", "")) return 1;
    if (!accept_worker(listener, workerA, connA)) return stop("worker A did not connect");
    if (!greet(connA, bootA, snap.coordinator_epoch.value(), 1, err)) return stop("A hello", err);
    if (!serve_register(connA, rt, syn->id(), snap, 2, regA, recA, err)) return stop("A register", err);
    PROOF(regA.ok, "worker A registered buffer id=1 gen=1 under boot=1");
    if (!regA.ok) return stop("worker A has no registration", regA.explanation);

    // Worker B (access) on the same registration. Worker A stays connected.
    {
        Worker workerB;
        Connection c;
        if (o.scenario && !workerB.spawn(o.worker_exe, host, portstr, "access",
                                         std::to_string(recA.id.value()) + " " + std::to_string(bootA) + " " +
                                         std::to_string(recA.remote_key.key_generation.value()) + " 1")) return 1;
        if (!accept_worker(listener, workerB, c)) return stop("worker B did not connect");
        if (!greet(c, next_boot++, snap.coordinator_epoch.value(), 3, err)) return stop("B hello", err);
        protocol::Frame f;
        std::uint64_t regV = 0, off = 0, len = 0, kind = 0, bootArg = 0, expKey = 0; std::uint8_t access = 0;
        if (!recv_frame(c.s, f, err)) return stop("B access", err);
        if (f.kind != protocol::MessageKind::REQUEST_ACCESS ||
            !wire::decode_access(f.payload, regV, off, len, kind, access, bootArg, expKey)) return stop("B access", "not a valid REQUEST_ACCESS");
        // The decision is about the operation the worker asked for.
        RemoteAccessRequest q = access_to(recA, envelope_epoch_boot(snap, bootArg));
        q.source_registration = RegistrationId(regV); q.offset = off; q.length = len;
        q.kind = static_cast<OperationKind>(kind); q.required_rights = access;
        q.expected_remote_key_generation = RemoteKeyGeneration(expKey);
        const AccessDecision d = rt.validate_remote_access(q);
        if (!send_frame(c.s, protocol::MessageKind::REQUEST_ACCESS_ACK, 4,
                        wire::encode_access_ack(static_cast<std::uint8_t>(d.outcome), d.explanation))) return stop("B access", "send");
        PROOF(d.outcome == AccessOutcome::ALLOW, "worker B remote " + std::string(operation_kind_name(q.kind)) +
              " to worker A's buffer allowed under current authority");
        if (o.scenario) PROOF(workerB.wait_exit() == 0, "worker B received the ALLOW in its own process");
        // Stale boot rejected.
        q.authority = envelope_epoch_boot(snap, 99);
        const AccessDecision d2 = rt.validate_remote_access(q);
        PROOF(d2.outcome == AccessOutcome::REJECT_STALE_BOOT,
              "stale-boot access rejected (" + std::string(access_outcome_name(d2.outcome)) + ")");
    }

    if (o.scenario) {
        const bool alive = !workerA.exited();
        const bool killed = workerA.kill(77);
        const bool ended = workerA.wait_exit() == 77;
        char byte = 0;
        const bool silent = ::recv(connA.s, &byte, 1, 0) <= 0;
        PROOF(alive && killed && ended && silent, "worker A killed as a real OS process");
    }
    connA.close();

    rt.note_participant_restart();
    PROOF(rt.current_epoch() == snap.coordinator_epoch.next() && rt.authority().worker_boot != snap.worker_boot &&
          rt.accounting().participant_restarts.get() == 1,
          "coordinator epoch advanced and participant restart noted after worker A loss");

    // Old registration authority is now stale.
    {
        const AccessDecision d = rt.validate_remote_access(access_to(recA, envelope(snap)));
        PROOF(d.outcome == AccessOutcome::REJECT_STALE_EPOCH, "old registration authority stale after restart (" + std::string(access_outcome_name(d.outcome)) + ")");
        // The registration itself is stale, not only the old envelope: the
        // current incarnation's own authority must not revive it either.
        const AccessDecision dc = rt.validate_remote_access(access_to(recA, envelope(rt.authority())));
        PROOF(dc.outcome == AccessOutcome::REJECT_STALE_EPOCH, "old registration rejected under the current incarnation's authority (" + std::string(access_outcome_name(dc.outcome)) + ")");
    }

    // Release worker A's stale registration so the buffer can be
    // re-registered under the fresh incarnation.
    {
        const RevokeResult rz = rt.revoke(recA.id, RevocationMode::HARD_REVOKE);
        PROOF(rz.ok && rz.lifecycle == RegistrationLifecycle::REVOKED && rz.keys_invalidated,
              "worker A's stale registration revoked; buffer slot freed");
    }

    // Fresh worker A' restarts under a new WorkerBootId. Its memory is a new
    // allocation, so it registers buffer generation 2.
    RegisterResult regNew;
    RegistrationRecord recNew;
    AuthoritySnapshot fresh;
    {
        Worker workerNew;
        Connection c;
        if (o.scenario && !workerNew.spawn(o.worker_exe, host, portstr, "register-fresh", "")) return 1;
        if (!accept_worker(listener, workerNew, c)) return stop("worker A' did not connect");
        const std::uint64_t bootNew = next_boot++;
        fresh = snapshot(rt.current_epoch(), WorkerBootId(bootNew));
        fresh.owner_generation = snap.owner_generation.next(); // the owner restarted as well.
        rt.set_authority(fresh);
        if (!greet(c, bootNew, fresh.coordinator_epoch.value(), 5, err)) return stop("A' hello", err);
        if (!serve_register(c, rt, syn->id(), fresh, 6, regNew, recNew, err)) return stop("A' register", err);
        PROOF(regNew.ok, "fresh worker A' re-registered buffer under new WorkerBootId=" + std::to_string(bootNew));
        if (!regNew.ok) return stop("worker A' has no registration", regNew.explanation);
        if (o.scenario) PROOF(workerNew.wait_exit() == 0, "worker A' received its registration in its own process");
    }

    // Replay every stale class against the fresh registration.
    {
        std::string ex;
        const RemoteKeyGeneration old_key = recNew.remote_key.key_generation;
        const bool rotated = rt.rotate_key(recNew.id, ex) && rt.get_registration(recNew.id, recNew);
        const RemoteAccessRequest current = access_to(recNew, envelope(fresh));
        PROOF(rotated && rt.validate_remote_access(current).outcome == AccessOutcome::ALLOW,
              "current authority accepted before the replay");
        const ProtectionDomainId gone = rt.create_protection_domain(NodeId(1), ProcessId(1));
        rt.destroy_protection_domain(gone);

        const auto replay = [&](const char* name, const RemoteAccessRequest& q, AccessOutcome expected) {
            const AccessDecision d = rt.validate_remote_access(q);
            PROOF(d.outcome == expected, std::string("stale ") + name + " rejected (" + std::string(access_outcome_name(d.outcome)) + ")");
        };
        RemoteAccessRequest q = current;
        q.authority.coordinator_epoch = snap.coordinator_epoch;
        replay("CoordinatorEpoch", q, AccessOutcome::REJECT_STALE_EPOCH);
        q = current; q.authority.worker_boot = snap.worker_boot;
        replay("WorkerBootId", q, AccessOutcome::REJECT_STALE_BOOT);
        q = current; q.authority.owner_generation = snap.owner_generation;
        replay("OwnerGeneration", q, AccessOutcome::REJECT_PERMISSION);
        q = current; q.expected_buffer_generation = recA.buffer_generation;
        replay("BufferGeneration", q, AccessOutcome::REJECT_STALE_BUFFER);
        q = current; q.expected_registration_generation = recNew.registration_generation.next();
        replay("RegistrationGeneration", q, AccessOutcome::REJECT_STALE_REGISTRATION);
        q = current; q.expected_remote_key_generation = old_key;
        replay("RemoteKeyGeneration", q, AccessOutcome::REJECT_STALE_KEY);
        q = current; q.domain = gone;
        replay("ProtectionDomainId", q, AccessOutcome::REJECT_DOMAIN);
        q = access_to(recA, envelope(fresh));
        replay("registration of the killed worker", q, AccessOutcome::REJECT_REVOKED);

        RegistrationRecord after;
        const AuthoritySnapshot now = rt.authority();
        PROOF(rt.get_registration(recNew.id, after) && after.lifecycle == RegistrationLifecycle::ACTIVE &&
              after.remote_key.key_generation == recNew.remote_key.key_generation &&
              now.coordinator_epoch == fresh.coordinator_epoch && now.worker_boot == fresh.worker_boot &&
              now.owner_generation == fresh.owner_generation &&
              rt.validate_remote_access(current).outcome == AccessOutcome::ALLOW,
              "the replays left the current authoritative state unchanged");

        syn->advance_backend_generation();
        replay("BackendGeneration", current, AccessOutcome::REJECT_BACKEND);
    }
    (void)dom;

    std::printf("SUMMARY success=%d failure=%d\n", g_success, g_failure);
    if (g_proof) std::fprintf(g_proof, "SUMMARY success=%d failure=%d\n", g_success, g_failure);
    std::fflush(stdout);
    return g_failure == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    Options o;
    if (!parse_options(argc, argv, o)) {
        std::printf("rdma-buffer-coordinator [--port <0-65535>] [--worker <exe>] [--proof <file>] [--scenario]\n");
        return 2;
    }
    if (!o.proof_path.empty()) {
        g_proof = std::fopen(o.proof_path.c_str(), "w");
        if (g_proof == nullptr) return stop("cannot write the proof file", o.proof_path);
    }

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return stop("WSAStartup failed");
#endif

    Connection listener;
    listener.s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener.s == RDB_INVALID) return stop("socket failed");
    int on = 1;
#ifdef _WIN32
    // On Windows SO_REUSEADDR would let a second coordinator take over the port.
    const int option = SO_EXCLUSIVEADDRUSE;
#else
    const int option = SO_REUSEADDR;
#endif
    if (setsockopt(listener.s, SOL_SOCKET, option, reinterpret_cast<const char*>(&on), sizeof(on)) != 0) return stop("setsockopt failed");
    sockaddr_in ba{};
    ba.sin_family = AF_INET;
    ba.sin_port = htons(static_cast<unsigned short>(o.port));
    inet_pton(AF_INET, "127.0.0.1", &ba.sin_addr);
    if (::bind(listener.s, reinterpret_cast<sockaddr*>(&ba), sizeof(ba)) != 0 || ::listen(listener.s, 8) != 0) {
        return stop("bind/listen failed");
    }
    socklen_t length = sizeof(ba);
    if (::getsockname(listener.s, reinterpret_cast<sockaddr*>(&ba), &length) != 0) return stop("getsockname failed");

    const int rc = run(o, listener.s, ntohs(ba.sin_port));
    if (g_proof) std::fclose(g_proof);
    return rc;
}
