// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs
//
// Contract tests: registrations stay bound to what they were issued for, ended
// authority also ends at the backend, and recovery brings nothing back to life.
// `test_contract --only <case>` runs one case.

#include "fixture.hpp"
#include "rdmabuffer/codec.hpp"
#include "test_framework.hpp"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

using namespace rdmabuffer;

namespace {

constexpr AccessMask read_write = AccessRight::REMOTE_READ | AccessRight::REMOTE_WRITE;
constexpr AccessMask write_only = access_mask(AccessRight::REMOTE_WRITE);

BufferDescriptor buffer(std::uint64_t id, std::uint64_t gen, AccessMask rights = read_write) {
    return testutil::make_buffer(id, gen, MemoryDomain::SYNTHETIC_REMOTE_CAPABLE, 4096, 4096, rights);
}

RemoteAccessRequest request(const Rdmabuffer& rt, RegistrationId id, const AuthorityEnvelope& env) {
    RegistrationRecord rec;
    rt.get_registration(id, rec);
    RemoteAccessRequest q;
    q.source_registration = id; q.offset = 0; q.length = 64;
    q.kind = OperationKind::WRITE; q.required_rights = write_only;
    q.expected_buffer_generation = rec.buffer_generation;
    q.expected_registration_generation = rec.registration_generation;
    q.expected_remote_key_generation = rec.remote_key.key_generation;
    q.authority = env; q.domain = rec.domain_id; q.backend = rec.backend;
    q.node = env.node; q.process = env.process;
    return q;
}

AccessOutcome simulate(SyntheticBackend& b, std::uint64_t key_generation, std::uint64_t length = 64) {
    std::string ex;
    std::uint64_t delta = 0;
    return b.simulate_remote(OperationKind::WRITE, 0, length, key_generation, ex, delta);
}

// A backend whose answers the tests choose.
class LooseBackend final : public IBackend {
public:
    CapabilityState remote_write{CapabilityState::SUPPORTED};
    AccessMask extra_rights{0};
    std::uint64_t short_by{0};
    int failing_deregistrations{0};
    std::string label{"loose"};
    int live{0};

    BackendId id() const noexcept override { return BackendId(77); }
    std::string_view name() const noexcept override { return label; }
    Provenance provenance() const noexcept override { return Provenance::SYNTHETIC; }
    BackendGeneration generation() const noexcept override { return BackendGeneration(1); }
    BackendState state() const noexcept override { return BackendState::READY; }
    BackendCapabilities discover_capabilities() override { return capabilities(); }
    BackendCapabilities capabilities() const noexcept override {
        BackendCapabilities c;
        c.supported_domains.push_back(MemoryDomain::SYNTHETIC_REMOTE_CAPABLE);
        c.remote_read = CapabilityState::SUPPORTED;
        c.remote_write = remote_write;
        c.remote_atomic = CapabilityState::NOT_SUPPORTED;
        c.provenance = Provenance::SYNTHETIC;
        return c;
    }
    std::string can_register(const BufferDescriptor&) const override { return ""; }
    RegisterOutcome register_buffer(const BufferDescriptor& d, const RegistrationContext&,
                                    BackendRegistration& out) override {
        ++live;
        out.memory_region_id = MemoryRegionId(500);
        out.handle = "loose-1";
        out.registered_base = d.base.address;
        out.registered_length = d.byte_length - short_by;
        out.granted_access = static_cast<AccessMask>(d.requested_access | extra_rights);
        out.keys.remote_key_id = RemoteKeyId(501);
        out.keys.local_key_id = LocalKeyId(502);
        out.keys.remote_key_generation = RemoteKeyGeneration(1);
        out.keys.opaque_value = 503;
        out.keys.granted_access = out.granted_access;
        out.provenance = Provenance::SYNTHETIC;
        return {true, "REGISTERED", ""};
    }
    RegisterOutcome deregister_buffer(const RegisterHandle&) override {
        if (failing_deregistrations > 0) { --failing_deregistrations; return {false, "BUSY", "busy"}; }
        --live;
        return {true, "DEREGISTERED", ""};
    }
    RegisterOutcome query_registration(const RegisterHandle&, BackendRegistration&) override { return {true, "QUERIED", ""}; }
    AccessOutcome query_remote_access(const RegisterHandle&, const BackendKey&, OperationKind, std::uint64_t,
                                      std::uint64_t, std::string&) override { return AccessOutcome::ALLOW; }
    AccessOutcome revalidate(const RegisterHandle&, std::string&) override { return AccessOutcome::ALLOW; }
    bool abort_registration(const RegisterHandle&, std::string&) override { --live; return true; }
    bool rotate_key(const RegisterHandle&, RemoteKeyGeneration, std::string&) override { return true; }
    void advance_backend_generation() noexcept override {}
};

struct LooseRuntime {
    std::shared_ptr<LooseBackend> backend = std::make_shared<LooseBackend>();
    Rdmabuffer rt;
    ProtectionDomainId dom;
    BufferDescriptor d = buffer(1, 1, write_only);
    LooseRuntime() {
        rt.add_backend(backend);
        rt.set_authority(testutil::make_snapshot());
        dom = rt.create_protection_domain(NodeId(1), ProcessId(1));
        rt.create_buffer(d);
    }
    RegisterResult reg() { return rt.register_buffer(d, backend->id(), dom, testutil::make_envelope()); }
};

std::vector<std::uint8_t> bytes_of(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

std::vector<std::uint8_t> with_checksum(std::vector<std::uint8_t> body) {
    const std::uint32_t c = crc32(body.data(), body.size());
    for (int i = 0; i < 4; ++i) body.push_back(static_cast<std::uint8_t>((c >> (8 * i)) & 0xFF));
    return body;
}

// ---- ended authority ----

void hard_revoke_reaches_the_backend() {
    testutil::RegFixture f; f.init();
    REQUIRE(simulate(*f.backend, 1) == AccessOutcome::ALLOW);
    REQUIRE(f.rt.revoke(f.reg, RevocationMode::HARD_REVOKE).ok);
    CHECK(simulate(*f.backend, 1) != AccessOutcome::ALLOW);
    CHECK(simulate(*f.backend, 2) != AccessOutcome::ALLOW);
}

void reallocation_ends_the_backend_key() {
    testutil::RegFixture f; f.init();
    REQUIRE(f.rt.create_buffer(buffer(1, 2)).is_valid());
    CHECK(simulate(*f.backend, 1) != AccessOutcome::ALLOW);
}

void reallocation_ends_leases() {
    testutil::RegFixture f; f.init();
    REQUIRE(f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only).ok);
    REQUIRE(f.rt.create_buffer(buffer(1, 2)).is_valid());
    CHECK(f.rt.accounting().active_leases.get() == 0);
    std::string ex;
    CHECK(f.rt.deregister(f.reg, ex));
}

void reallocation_ends_a_pending_soft_revoke() {
    testutil::RegFixture f; f.init();
    REQUIRE(f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only).ok);
    REQUIRE(f.rt.revoke(f.reg, RevocationMode::SOFT_REVOKE).lifecycle == RegistrationLifecycle::REVOKING);
    REQUIRE(f.rt.create_buffer(buffer(1, 2)).is_valid());
    RegistrationRecord rec;
    REQUIRE(f.rt.get_registration(f.reg, rec));
    CHECK(rec.lifecycle == RegistrationLifecycle::STALE);
    CHECK(f.rt.accounting().active_registrations.get() == 0);
    CHECK(f.rt.accounting().active_leases.get() == 0);
}

void destroyed_domain_ends_leases_and_frees_the_buffer() {
    testutil::RegFixture f; f.init();
    const ProtectionDomainId other = f.rt.create_protection_domain(NodeId(1), ProcessId(1));
    REQUIRE(f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only).ok);
    REQUIRE(f.rt.destroy_protection_domain(f.domain));
    CHECK(f.rt.accounting().active_leases.get() == 0);
    CHECK(simulate(*f.backend, 1) != AccessOutcome::ALLOW);
    CHECK(f.rt.register_buffer(f.buffer, f.backend->id(), other, testutil::make_envelope()).ok);
}

void domain_is_destroyed_once() {
    testutil::RegFixture f; f.init();
    f.rt.create_protection_domain(NodeId(1), ProcessId(1));
    CHECK(f.rt.destroy_protection_domain(f.domain));
    CHECK(!f.rt.destroy_protection_domain(f.domain));
    CHECK(f.rt.accounting().protection_domains.get() == 1);
}

void hard_revoke_ends_a_waiting_soft_revoke() {
    testutil::RegFixture f; f.init();
    REQUIRE(f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only).ok);
    REQUIRE(f.rt.revoke(f.reg, RevocationMode::SOFT_REVOKE).ok);
    const RevokeResult r = f.rt.revoke(f.reg, RevocationMode::HARD_REVOKE);
    CHECK(r.ok);
    CHECK(r.lifecycle == RegistrationLifecycle::REVOKED);
    CHECK(f.rt.accounting().active_leases.get() == 0);
    CHECK(f.rt.accounting().revocations.get() == 1);
    std::string ex;
    CHECK(f.rt.deregister(f.reg, ex));
}

void softly_revoked_buffer_can_be_registered_again() {
    testutil::RegFixture f; f.init();
    REQUIRE(f.rt.revoke(f.reg, RevocationMode::SOFT_REVOKE).lifecycle == RegistrationLifecycle::REVOKED);
    CHECK(f.rt.register_buffer(f.buffer, f.backend->id(), f.domain, testutil::make_envelope()).ok);
    // The same when the revoke completes with the last lease.
    testutil::RegFixture g; g.init();
    const LeaseAcquireResult l = g.rt.acquire_lease(g.reg, testutil::make_envelope(), write_only);
    REQUIRE(l.ok);
    REQUIRE(g.rt.revoke(g.reg, RevocationMode::SOFT_REVOKE).ok);
    REQUIRE(g.rt.release_lease(l.lease.id));
    CHECK(g.rt.register_buffer(g.buffer, g.backend->id(), g.domain, testutil::make_envelope()).ok);
}

void runtime_end_releases_the_backend() {
    auto b = std::make_shared<SyntheticBackend>(1);
    {
        Rdmabuffer rt;
        rt.add_backend(b);
        rt.set_authority(testutil::make_snapshot());
        const ProtectionDomainId dom = rt.create_protection_domain(NodeId(1), ProcessId(1));
        rt.create_buffer(buffer(1, 1));
        REQUIRE(rt.register_buffer(buffer(1, 1), b->id(), dom, testutil::make_envelope()).ok);
        REQUIRE(b->live_registrations() == 1);
    }
    CHECK(b->live_registrations() == 0);
}

void failed_deregistration_can_be_retried() {
    LooseRuntime l;
    const RegisterResult r = l.reg();
    REQUIRE(r.ok);
    l.backend->failing_deregistrations = 1;
    std::string ex;
    CHECK(!l.rt.deregister(r.registration, ex));
    CHECK(l.rt.deregister(r.registration, ex));
    CHECK(l.rt.accounting_clean());
    CHECK(l.backend->live == 0);
}

// ---- leases and reuse ----

void lease_generations_do_not_repeat() {
    testutil::RegFixture f; f.init();
    const LeaseAcquireResult a = f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only);
    const LeaseAcquireResult b = f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only);
    REQUIRE(f.rt.release_lease(a.lease.id));
    const LeaseAcquireResult c = f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only);
    CHECK(c.lease.lease_generation > b.lease.lease_generation);
}

void lease_needs_the_current_backend_generation() {
    testutil::RegFixture f; f.init();
    f.backend->advance_backend_generation();
    CHECK(!f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only).ok);
}

void policy_change_ends_reuse_and_leasing() {
    testutil::RegFixture f; f.init();
    AuthoritySnapshot s = testutil::make_snapshot();
    s.policy_generation = PolicyGeneration(2);
    f.rt.set_authority(s);
    CHECK(!f.rt.register_buffer_reuse(f.buffer, f.backend->id(), f.domain, testutil::make_envelope()).ok);
    CHECK(!f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only).ok);
}

void reuse_needs_memory_inside_the_registration() {
    testutil::RegFixture f; f.init();
    BufferDescriptor longer = f.buffer; longer.byte_length = 8192;
    CHECK(!f.rt.register_buffer_reuse(longer, f.backend->id(), f.domain, testutil::make_envelope()).ok);
    BufferDescriptor moved = f.buffer; moved.base.address = 0x9000;
    CHECK(!f.rt.register_buffer_reuse(moved, f.backend->id(), f.domain, testutil::make_envelope()).ok);
}

void reuse_without_a_candidate_is_a_miss() {
    testutil::RegFixture f; f.init();
    CHECK(!f.rt.register_buffer_reuse(buffer(9, 1), f.backend->id(), f.domain, testutil::make_envelope()).ok);
    CHECK(f.rt.accounting().registration_misses.get() == 1);
}

// ---- authority ----

void owner_restart_ends_the_registration() {
    testutil::RegFixture f; f.init();
    AuthoritySnapshot s = testutil::make_snapshot();
    s.owner_generation = OwnerGeneration(2);
    f.rt.set_authority(s);
    AuthorityEnvelope now = testutil::make_envelope();
    now.owner_generation = OwnerGeneration(2);
    CHECK(f.rt.validate_remote_access(request(f.rt, f.reg, now)).outcome != AccessOutcome::ALLOW);
    CHECK(!f.rt.acquire_lease(f.reg, now, write_only).ok);
    CHECK(!f.rt.register_buffer_reuse(f.buffer, f.backend->id(), f.domain, now).ok);
}

void nic_generation_ends_the_remote_key() {
    testutil::RegFixture f; f.init();
    AuthoritySnapshot s = testutil::make_snapshot();
    s.nic_generation = NicGeneration(2);
    f.rt.set_authority(s);
    CHECK(f.rt.validate_remote_access(request(f.rt, f.reg, testutil::make_envelope())).outcome == AccessOutcome::REJECT_STALE_KEY);
}

void unnamed_generations_are_not_current() {
    testutil::RegFixture f; f.init();
    const RemoteAccessRequest good = request(f.rt, f.reg, testutil::make_envelope());
    REQUIRE(f.rt.validate_remote_access(good).outcome == AccessOutcome::ALLOW);
    RemoteAccessRequest q = good; q.expected_remote_key_generation = RemoteKeyGeneration{};
    CHECK(f.rt.validate_remote_access(q).outcome == AccessOutcome::REJECT_STALE_KEY);
    q = good; q.expected_buffer_generation = BufferGeneration{};
    CHECK(f.rt.validate_remote_access(q).outcome == AccessOutcome::REJECT_STALE_BUFFER);
    q = good; q.expected_registration_generation = RegistrationGeneration{};
    CHECK(f.rt.validate_remote_access(q).outcome == AccessOutcome::REJECT_STALE_REGISTRATION);
    q = good; q.authority.owner_generation = OwnerGeneration{};
    CHECK(f.rt.validate_remote_access(q).outcome == AccessOutcome::REJECT_PERMISSION);
    q = good; q.authority.worker_generation = WorkerGeneration{};
    CHECK(f.rt.validate_remote_access(q).outcome == AccessOutcome::REJECT_PERMISSION);
}

void another_process_or_nic_is_refused() {
    testutil::RegFixture f; f.init();
    const RemoteAccessRequest good = request(f.rt, f.reg, testutil::make_envelope());
    RemoteAccessRequest q = good; q.authority.process = ProcessId(2);
    CHECK(f.rt.validate_remote_access(q).outcome == AccessOutcome::REJECT_PERMISSION);
    q = good; q.nic = NicId(12345);
    CHECK(f.rt.validate_remote_access(q).outcome == AccessOutcome::REJECT_TRANSPORT);
}

// ---- registration ----

void registration_covers_the_created_buffer_only() {
    auto b = std::make_shared<SyntheticBackend>(1);
    Rdmabuffer rt;
    rt.add_backend(b);
    rt.set_authority(testutil::make_snapshot());
    const ProtectionDomainId dom = rt.create_protection_domain(NodeId(1), ProcessId(1));
    const BufferDescriptor d = buffer(1, 1, access_mask(AccessRight::REMOTE_READ));
    rt.create_buffer(d);
    const auto refused = [&](const BufferDescriptor& x) {
        return !rt.register_buffer(x, b->id(), dom, testutil::make_envelope()).ok;
    };
    BufferDescriptor x = d; x.byte_length = 1u << 20;
    REQUIRE(refused(x));
    x = d; x.base.address = 0x100000;
    REQUIRE(refused(x));
    x = d; x.requested_access = read_write;
    REQUIRE(refused(x));
    BufferDescriptor theirs = buffer(2, 1); theirs.owner = OwnerId(2);
    rt.create_buffer(theirs);
    CHECK(refused(theirs));
    CHECK(!refused(d));
}

void pinned_only_memory_has_no_remote_key() {
    auto b = std::make_shared<SyntheticBackend>(1);
    Rdmabuffer rt;
    rt.add_backend(b);
    rt.set_authority(testutil::make_snapshot());
    const ProtectionDomainId dom = rt.create_protection_domain(NodeId(1), ProcessId(1));
    BufferDescriptor remote = buffer(1, 1); remote.registration_mode = RegistrationMode::PIN_ONLY;
    rt.create_buffer(remote);
    CHECK(!rt.register_buffer(remote, b->id(), dom, testutil::make_envelope()).ok);
    BufferDescriptor local = buffer(2, 1, AccessRight::LOCAL_READ | AccessRight::LOCAL_WRITE);
    local.registration_mode = RegistrationMode::PIN_ONLY;
    rt.create_buffer(local);
    const RegisterResult r = rt.register_buffer(local, b->id(), dom, testutil::make_envelope());
    REQUIRE(r.ok);
    RegistrationRecord rec;
    REQUIRE(rt.get_registration(r.registration, rec));
    CHECK(!rec.has_valid_remote_key());
    CHECK(rt.accounting().remote_keys.get() == 0);
    CHECK(rt.register_buffer_reuse(local, b->id(), dom, testutil::make_envelope()).ok);
    std::string ex;
    CHECK(rt.deregister(r.registration, ex));
    CHECK(rt.accounting_clean());
}

void unknown_capability_is_not_granted() {
    LooseRuntime l;
    l.backend->remote_write = CapabilityState::UNKNOWN;
    CHECK(!l.reg().ok);
    CHECK(l.backend->live == 0);
    // Support that is withdrawn later ends the access as well.
    LooseRuntime k;
    const RegisterResult r = k.reg();
    REQUIRE(r.ok);
    k.backend->remote_write = CapabilityState::UNKNOWN;
    CHECK(k.rt.validate_remote_access(request(k.rt, r.registration, testutil::make_envelope())).outcome ==
          AccessOutcome::REJECT_UNKNOWN_CAPABILITY);
}

void surplus_rights_are_not_granted() {
    LooseRuntime l;
    l.backend->extra_rights = access_mask(AccessRight::REMOTE_READ);
    const RegisterResult r = l.reg();
    REQUIRE(r.ok);
    RegistrationRecord rec;
    REQUIRE(l.rt.get_registration(r.registration, rec));
    CHECK(rec.granted_access == write_only);
    CHECK(rec.remote_key.access == write_only);
}

void partly_registered_buffer_is_rolled_back() {
    LooseRuntime l;
    l.backend->short_by = 1024;
    CHECK(!l.reg().ok);
    CHECK(l.backend->live == 0);
    CHECK(l.rt.accounting_clean());
}

void backend_rollover_during_registration_is_rolled_back() {
    auto b = std::make_shared<testutil::HookBackend>(1);
    Rdmabuffer rt;
    rt.add_backend(b);
    rt.set_authority(testutil::make_snapshot());
    const ProtectionDomainId dom = rt.create_protection_domain(NodeId(1), ProcessId(1));
    rt.create_buffer(buffer(1, 1));
    b->on_register = [&]() { b->advance_backend_generation(); };
    CHECK(!rt.register_buffer(buffer(1, 1), b->id(), dom, testutil::make_envelope()).ok);
    CHECK(b->live_registrations() == 0);
    CHECK(rt.register_buffer(buffer(1, 1), b->id(), dom, testutil::make_envelope()).ok);
}

void synthetic_keys_are_labelled_synthetic() {
    testutil::RegFixture f; f.init();
    RegistrationRecord rec;
    REQUIRE(f.rt.get_registration(f.reg, rec));
    CHECK(rec.transport_class == TransportClass::SYNTHETIC);
    CHECK(rec.remote_key.transport == TransportClass::SYNTHETIC);
    CHECK(rec.local_key.transport == TransportClass::SYNTHETIC);
}

void buffer_bytes_do_not_wrap() {
    Rdmabuffer rt;
    BufferDescriptor a = buffer(1, 1); a.byte_length = UINT64_MAX - 4096;
    BufferDescriptor b = buffer(2, 1); b.byte_length = 8192;
    REQUIRE(rt.create_buffer(a).is_valid());
    CHECK(!rt.create_buffer(b).is_valid());
    CHECK(rt.accounting().live_buffer_bytes.get() == UINT64_MAX - 4096);
}

void summaries_count_per_backend() {
    testutil::RegFixture f; f.init();
    f.rt.add_backend(std::make_shared<ReferenceBackend>());
    const ProtectionDomainId gone = f.rt.create_protection_domain(NodeId(1), ProcessId(1));
    f.rt.destroy_protection_domain(gone);
    for (const BackendInfo& i : f.rt.backend_summaries()) {
        CHECK(i.registration_count == (i.id == f.backend->id() ? 1u : 0u));
        CHECK(i.prot_domain_count == 1);
    }
}

// ---- keys and backends ----

void failed_rotation_is_not_reported() {
    testutil::RegFixture f; f.init();
    f.backend->simulate_backend_restart();
    std::string ex;
    CHECK(!f.rt.rotate_key(f.reg, ex));
    RegistrationRecord rec;
    REQUIRE(f.rt.get_registration(f.reg, rec));
    CHECK(rec.remote_key.key_generation == f.key_gen);
}

void rotated_key_values_do_not_return() {
    testutil::RegFixture f; f.init();
    RegistrationRecord rec;
    REQUIRE(f.rt.get_registration(f.reg, rec));
    const std::uint64_t first = rec.remote_key.opaque_value;
    std::string ex;
    REQUIRE(f.rt.rotate_key(f.reg, ex));
    REQUIRE(f.rt.rotate_key(f.reg, ex));
    REQUIRE(f.rt.get_registration(f.reg, rec));
    CHECK(rec.remote_key.opaque_value != first);
}

template <typename Backend>
void check_foreign_key(Backend& b, MemoryDomain domain) {
    RegistrationContext ctx;
    BackendRegistration one, two;
    REQUIRE(b.register_buffer(testutil::make_buffer(1, 1, domain, 4096, 4096, write_only), ctx, one).ok);
    REQUIRE(b.register_buffer(testutil::make_buffer(2, 1, domain, 4096, 4096, write_only), ctx, two).ok);
    std::string ex;
    const RegisterHandle h{one.memory_region_id, one.handle};
    CHECK(b.query_remote_access(h, one.keys, OperationKind::WRITE, 0, 8, ex) == AccessOutcome::ALLOW);
    CHECK(b.query_remote_access(h, two.keys, OperationKind::WRITE, 0, 8, ex) == AccessOutcome::REJECT_STALE_KEY);
}

void key_of_another_registration_is_refused() {
    SyntheticBackend syn(1);
    check_foreign_key(syn, MemoryDomain::SYNTHETIC_REMOTE_CAPABLE);
    ReferenceBackend ref;
    check_foreign_key(ref, MemoryDomain::HOST_PINNED);
}

void required_alignment_is_a_minimum() {
    SyntheticBackend syn(1);
    const auto aligned = [](std::uint64_t alignment, MemoryDomain domain) {
        return testutil::make_buffer(1, 1, domain, 4096, alignment, write_only, 0x10000);
    };
    CHECK(syn.can_register(aligned(8192, MemoryDomain::SYNTHETIC_REMOTE_CAPABLE)).empty());
    CHECK(!syn.can_register(aligned(64, MemoryDomain::SYNTHETIC_REMOTE_CAPABLE)).empty());
    ReferenceBackend ref;
    REQUIRE(ref.capabilities().required_alignment > 64);
    CHECK(!ref.can_register(aligned(64, MemoryDomain::HOST_PINNED)).empty());
}

void empty_simulated_operation_is_answered() {
    testutil::RegFixture f; f.init();
    CHECK(simulate(*f.backend, 1, 0) == AccessOutcome::ALLOW);
}

void rollover_refreshes_the_reported_key() {
    SyntheticBackend b(1);
    RegistrationContext ctx;
    BackendRegistration out;
    REQUIRE(b.register_buffer(buffer(1, 1), ctx, out).ok);
    const RegisterHandle h{out.memory_region_id, out.handle};
    b.rollover_nic_generation();
    std::string ex;
    REQUIRE(b.revalidate(h, ex) == AccessOutcome::ALLOW);
    CHECK(b.query_remote_access(h, out.keys, OperationKind::WRITE, 0, 8, ex) == AccessOutcome::REJECT_STALE_KEY);
    REQUIRE(b.query_registration(h, out).ok);
    CHECK(b.query_remote_access(h, out.keys, OperationKind::WRITE, 0, 8, ex) == AccessOutcome::ALLOW);
}

// ---- persistence ----

void key_values_are_not_saved() {
    testutil::RegFixture f; f.init();
    std::string err;
    REQUIRE(f.rt.save("contract_keys.bin", err));
    PersistableState s;
    REQUIRE(persistence::parse(bytes_of("contract_keys.bin"), s, err));
    REQUIRE(s.remote_key_history.size() == 1);
    REQUIRE(s.local_key_history.size() == 1);
    CHECK(s.remote_key_history[0].opaque_value == 0);
    CHECK(s.local_key_history[0].opaque_value == 0);
    std::filesystem::remove("contract_keys.bin");
}

void unreadable_state_is_not_saved() {
    LooseRuntime l;
    std::string err;
    REQUIRE(l.rt.save("contract_name.bin", err));
    const std::vector<std::uint8_t> before = bytes_of("contract_name.bin");
    l.backend->label = std::string(300, 'x'); // the format holds 256 characters.
    CHECK(!l.rt.save("contract_name.bin", err));
    CHECK(!err.empty());
    CHECK(bytes_of("contract_name.bin") == before);
    std::filesystem::remove("contract_name.bin");
}

void saves_do_not_share_a_temporary_file() {
    testutil::RegFixture f; f.init();
    std::filesystem::create_directories("contract_tmp.bin.tmp"); // the name is taken.
    std::string err;
    CHECK(f.rt.save("contract_tmp.bin", err));
    CHECK(f.rt.save("contract_tmp.bin", err)); // and replacing works too.
    PersistableState s;
    CHECK(persistence::parse(bytes_of("contract_tmp.bin"), s, err));
    std::filesystem::remove_all("contract_tmp.bin.tmp");
    std::filesystem::remove("contract_tmp.bin");
}

void ended_identities_are_not_issued_again() {
    testutil::RegFixture f; f.init();
    const LeaseAcquireResult l = f.rt.acquire_lease(f.reg, testutil::make_envelope(), write_only);
    REQUIRE(l.ok);
    REQUIRE(f.rt.release_lease(l.lease.id));
    std::string err;
    REQUIRE(f.rt.deregister(f.reg, err));
    REQUIRE(f.rt.destroy_protection_domain(f.domain));
    REQUIRE(f.rt.save("contract_ids.bin", err));

    auto b = std::make_shared<SyntheticBackend>(2);
    Rdmabuffer rt;
    rt.add_backend(b);
    rt.set_authority(testutil::make_snapshot(2, 2));
    RecoveryReport rep;
    REQUIRE(rt.recover("contract_ids.bin", err, rep));
    const AuthorityEnvelope now = testutil::make_envelope(2, 2);
    const ProtectionDomainId dom = rt.create_protection_domain(NodeId(1), ProcessId(1));
    CHECK(dom != f.domain);
    rt.create_buffer(buffer(5, 1));
    const RegisterResult r = rt.register_buffer(buffer(5, 1), b->id(), dom, now);
    REQUIRE(r.ok);
    CHECK(r.registration != f.reg);
    const LeaseAcquireResult again = rt.acquire_lease(r.registration, now, write_only);
    REQUIRE(again.ok);
    // The holder of the old lease cannot release the new one.
    CHECK(!rt.release_lease(l.lease.id));
    std::filesystem::remove("contract_ids.bin");
}

void revoked_registration_stays_revoked_after_recovery() {
    testutil::RegFixture f; f.init();
    REQUIRE(f.rt.revoke(f.reg, RevocationMode::HARD_REVOKE).ok);
    std::string err;
    REQUIRE(f.rt.save("contract_revoked.bin", err));
    Rdmabuffer rt;
    RecoveryReport rep;
    REQUIRE(rt.recover("contract_revoked.bin", err, rep));
    RegistrationRecord rec;
    REQUIRE(rt.get_registration(f.reg, rec));
    CHECK(rec.lifecycle == RegistrationLifecycle::REVOKED);
    CHECK(rec.freshness == Freshness::STALE);
    CHECK(rt.deregister(f.reg, err));
    std::filesystem::remove("contract_revoked.bin");
}

void recovered_buffer_needs_a_new_generation() {
    testutil::RegFixture f; f.init();
    std::string err;
    REQUIRE(f.rt.save("contract_buffer.bin", err));
    auto b = std::make_shared<SyntheticBackend>(2);
    Rdmabuffer rt;
    rt.add_backend(b);
    rt.set_authority(testutil::make_snapshot(2, 2));
    RecoveryReport rep;
    REQUIRE(rt.recover("contract_buffer.bin", err, rep));
    const AuthorityEnvelope now = testutil::make_envelope(2, 2);
    const ProtectionDomainId dom = rt.create_protection_domain(NodeId(1), ProcessId(1));
    // The address belonged to the process that is gone.
    CHECK(!rt.register_buffer(f.buffer, b->id(), dom, now).ok);
    BufferDescriptor fresh = f.buffer; fresh.generation = BufferGeneration(2);
    REQUIRE(rt.create_buffer(fresh).is_valid());
    CHECK(rt.register_buffer(fresh, b->id(), dom, now).ok);
    std::filesystem::remove("contract_buffer.bin");
}

void recovered_authority_is_a_new_incarnation() {
    testutil::RegFixture f; f.init();
    std::string err;
    REQUIRE(f.rt.save("contract_authority.bin", err));
    Rdmabuffer rt;
    RecoveryReport rep;
    REQUIRE(rt.recover("contract_authority.bin", err, rep));
    CHECK(rt.authority().coordinator_epoch == CoordinatorEpoch(2));
    CHECK(validate_authority(rt.authority(), testutil::make_envelope()).outcome != AccessOutcome::ALLOW);
    std::filesystem::remove("contract_authority.bin");
}

void recovery_error_is_in_the_report() {
    Rdmabuffer rt;
    std::string err;
    RecoveryReport rep;
    CHECK(!rt.recover("contract_missing.bin", err, rep));
    CHECK(rep.persistence_error == "IO_ERROR_OPEN");
}

PersistableState small_state() {
    PersistableState s;
    s.authority_snapshot = testutil::make_snapshot();
    s.buffers.push_back(buffer(1, 1));
    BackendInfo b;
    b.id = BackendId(1); b.name = "b";
    s.backend_capability_snapshot.push_back(b);
    return s;
}

void undefined_values_are_refused_by_name() {
    PersistableState out;
    std::string err;
    PersistableState s = small_state();
    REQUIRE(persistence::parse(persistence::serialize(s), out, err));
    s.backend_capability_snapshot[0].capabilities.remote_write = static_cast<CapabilityState>(9);
    CHECK(!persistence::parse(persistence::serialize(s), out, err));
    CHECK(err == "INVALID_ENUM");
    s = small_state(); s.buffers[0].requested_access = 0xE0;
    CHECK(!persistence::parse(persistence::serialize(s), out, err));
    s = small_state(); s.buffers[0].id = BufferId{};
    CHECK(!persistence::parse(persistence::serialize(s), out, err));
}

void digest_covers_rights_and_ownership() {
    const PersistableState a = small_state();
    PersistableState b = small_state(); b.buffers[0].requested_access = access_mask(AccessRight::REMOTE_READ);
    PersistableState c = small_state(); c.buffers[0].owner = OwnerId(2);
    CHECK(persistence::semantic_digest(a) != persistence::semantic_digest(b));
    CHECK(persistence::semantic_digest(a) != persistence::semantic_digest(c));
}

void version_1_states_are_still_read() {
    std::vector<std::uint8_t> blob = persistence::serialize(small_state());
    REQUIRE(blob[4] == 2);
    blob.resize(blob.size() - 4 - 3 * 8); // checksum and the three watermarks.
    blob[4] = 1;
    PersistableState out;
    std::string err;
    CHECK(persistence::parse(with_checksum(blob), out, err));
    CHECK(out.buffers.size() == 1);
}

void many_identities_are_checked_quickly() {
    PersistableState s = small_state();
    s.domains.reserve(400000);
    for (std::uint64_t i = 1; i <= 400000; ++i) s.domains.push_back(ProtectionDomainId(i));
    PersistableState out;
    std::string err;
    CHECK(persistence::parse(persistence::serialize(s), out, err));
    s.domains.push_back(ProtectionDomainId(1));
    CHECK(!persistence::parse(persistence::serialize(s), out, err));
    CHECK(err == "DUPLICATE_IDENTITY");
}

// ---- protocol payloads ----

void malformed_payloads_are_refused() {
    BufferDescriptor d;
    std::uint64_t dom = 0, backend = 0;
    std::vector<std::uint8_t> p = wire::encode_register(buffer(1, 1), 1, 0);
    REQUIRE(wire::decode_register(p, d, dom, backend));
    p.push_back(0);
    CHECK(!wire::decode_register(p, d, dom, backend));
    CHECK(!wire::decode_register(wire::encode_register(buffer(1, 0), 1, 0), d, dom, backend));
    BufferDescriptor wild = buffer(1, 1); wild.base.address = UINT64_MAX - 16;
    CHECK(!wire::decode_register(wire::encode_register(wild, 1, 0), d, dom, backend));

    std::uint64_t reg = 0, off = 0, len = 0, kind = 0, boot = 0, key = 0;
    std::uint8_t access = 0;
    CHECK(wire::decode_access(wire::encode_access(1, 0, 4, 1, 8, 1, 1), reg, off, len, kind, access, boot, key));
    CHECK(!wire::decode_access(wire::encode_access(1, 0, 4, 7, 8, 1, 1), reg, off, len, kind, access, boot, key));
    std::uint8_t outcome = 0;
    std::string msg;
    CHECK(!wire::decode_access_ack(wire::encode_access_ack(200, "x"), outcome, msg));
}

struct Case { const char* name; void (*fn)(); };
#define CASE(NAME) Case{#NAME, NAME}
const Case cases[] = {
    CASE(hard_revoke_reaches_the_backend),
    CASE(reallocation_ends_the_backend_key),
    CASE(reallocation_ends_leases),
    CASE(reallocation_ends_a_pending_soft_revoke),
    CASE(destroyed_domain_ends_leases_and_frees_the_buffer),
    CASE(domain_is_destroyed_once),
    CASE(hard_revoke_ends_a_waiting_soft_revoke),
    CASE(softly_revoked_buffer_can_be_registered_again),
    CASE(runtime_end_releases_the_backend),
    CASE(failed_deregistration_can_be_retried),
    CASE(lease_generations_do_not_repeat),
    CASE(lease_needs_the_current_backend_generation),
    CASE(policy_change_ends_reuse_and_leasing),
    CASE(reuse_needs_memory_inside_the_registration),
    CASE(reuse_without_a_candidate_is_a_miss),
    CASE(owner_restart_ends_the_registration),
    CASE(nic_generation_ends_the_remote_key),
    CASE(unnamed_generations_are_not_current),
    CASE(another_process_or_nic_is_refused),
    CASE(registration_covers_the_created_buffer_only),
    CASE(pinned_only_memory_has_no_remote_key),
    CASE(unknown_capability_is_not_granted),
    CASE(surplus_rights_are_not_granted),
    CASE(partly_registered_buffer_is_rolled_back),
    CASE(backend_rollover_during_registration_is_rolled_back),
    CASE(synthetic_keys_are_labelled_synthetic),
    CASE(buffer_bytes_do_not_wrap),
    CASE(summaries_count_per_backend),
    CASE(failed_rotation_is_not_reported),
    CASE(rotated_key_values_do_not_return),
    CASE(key_of_another_registration_is_refused),
    CASE(required_alignment_is_a_minimum),
    CASE(empty_simulated_operation_is_answered),
    CASE(rollover_refreshes_the_reported_key),
    CASE(key_values_are_not_saved),
    CASE(unreadable_state_is_not_saved),
    CASE(saves_do_not_share_a_temporary_file),
    CASE(ended_identities_are_not_issued_again),
    CASE(revoked_registration_stays_revoked_after_recovery),
    CASE(recovered_buffer_needs_a_new_generation),
    CASE(recovered_authority_is_a_new_incarnation),
    CASE(recovery_error_is_in_the_report),
    CASE(undefined_values_are_refused_by_name),
    CASE(digest_covers_rights_and_ownership),
    CASE(version_1_states_are_still_read),
    CASE(many_identities_are_checked_quickly),
    CASE(malformed_payloads_are_refused),
};

} // namespace

int main(int argc, char** argv) {
    const std::string only = argc == 3 && std::string(argv[1]) == "--only" ? argv[2] : "";
    for (const Case& c : cases) {
        if (only.empty() || only == c.name) testfw::tests().emplace_back(c.name, c.fn);
    }
    if (testfw::tests().empty()) { std::printf("no such case: %s\n", only.c_str()); return 2; }
    return testfw::run_all();
}
