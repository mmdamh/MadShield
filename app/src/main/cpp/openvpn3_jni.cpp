/*
 * MadShield OpenVPN 3 JNI adapter.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * OpenVPN 3 itself remains an unmodified, separately pinned upstream source.
 * The core receives a private SOCK_DGRAM socketpair as its TUN descriptor.
 * The opposite endpoint is reserved for the userspace IP stack; it is NOT the
 * Android VpnService TUN descriptor and is never shared with hev/sing-tun.
 *
 * This is a transport endpoint, not yet a complete IP stack. Do not expose it
 * as a usable upstream until the lwIP adapter and engine dialer are connected.
 */

#include <jni.h>
#include <android/log.h>

#include "ovpncli.hpp"
#include <openvpn/client/dns_options.hpp>

#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <cstdint>
#include <stdexcept>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {
constexpr const char *TAG = "MadShieldOpenVPN";
JavaVM *g_vm = nullptr;

class EnvScope {
public:
    EnvScope() {
        if (!g_vm) return;
        const jint state = g_vm->GetEnv(reinterpret_cast<void **>(&env_), JNI_VERSION_1_6);
        if (state == JNI_EDETACHED) {
            if (g_vm->AttachCurrentThread(&env_, nullptr) == JNI_OK) attached_ = true;
        } else if (state != JNI_OK) {
            env_ = nullptr;
        }
    }
    ~EnvScope() {
        if (attached_ && g_vm) g_vm->DetachCurrentThread();
    }
    JNIEnv *get() const { return env_; }
private:
    JNIEnv *env_ = nullptr;
    bool attached_ = false;
};

class MadShieldOpenVPN final : public openvpn::ClientAPI::OpenVPNClient {
public:
    explicit MadShieldOpenVPN(JNIEnv *env, jobject vpnService) {
        service_ = env->NewGlobalRef(vpnService);
        jclass cls = env->GetObjectClass(vpnService);
        protectMethod_ = env->GetMethodID(cls, "protect", "(I)Z");
        env->DeleteLocalRef(cls);
        if (!protectMethod_) {
            env->DeleteGlobalRef(service_);
            service_ = nullptr;
            throw std::runtime_error("VpnService.protect(int) is unavailable");
        }
    }

    ~MadShieldOpenVPN() override {
        stop();
        if (worker_.joinable()) worker_.join();
        close_stack_endpoint();
        EnvScope scope;
        if (JNIEnv *env = scope.get(); env && service_) env->DeleteGlobalRef(service_);
    }

    bool start(const std::string &profile, const std::string &username, const std::string &password) {
        {
            std::lock_guard<std::mutex> guard(stateMutex_);
            if (started_) return false;
        }
        if (worker_.joinable()) worker_.join();
        std::lock_guard<std::mutex> guard(stateMutex_);
        if (started_) return false;
        openvpn::ClientAPI::Config config;
        config.content = profile;
        const auto evaluated = eval_config(config);
        if (evaluated.error) {
            push("PROFILE_ERROR\t" + evaluated.message);
            return false;
        }

        openvpn::ClientAPI::ProvideCreds creds;
        creds.username = username;
        creds.password = password;
        const auto credStatus = provide_creds(creds);
        if (credStatus.error) {
            push("CREDENTIAL_ERROR\t" + credStatus.message);
            return false;
        }

        started_ = true;
        worker_ = std::thread([this]() {
            try {
                const auto status = connect();
                if (status.error) push("CONNECT_ERROR\t" + status.message);
                else push("CONNECT_EXIT\t" + status.status);
            } catch (const std::exception &e) {
                push(std::string("NATIVE_ERROR\t") + e.what());
            } catch (...) {
                push("NATIVE_ERROR\tunknown native exception");
            }
            std::lock_guard<std::mutex> guard(stateMutex_);
            started_ = false;
        });
        return true;
    }

    int packet_fd() {
        std::lock_guard<std::mutex> guard(tunMutex_);
        return stackFd_ >= 0 ? fcntl(stackFd_, F_DUPFD_CLOEXEC, 0) : -1;
    }

    bool attach_packet_relay(int port, const std::string &token) {
        if (token.size() != 32) return false;
        if (port < 1 || port > 65535) return false;
        if (relayRunning_.load()) return false;
        if (relayWorker_.joinable()) relayWorker_.join();

        int packetFd = -1;
        {
            std::lock_guard<std::mutex> guard(tunMutex_);
            if (stackFd_ < 0 || tunClosing_) return false;
            packetFd = fcntl(stackFd_, F_DUPFD_CLOEXEC, 0);
        }
        if (packetFd < 0) return false;

        const int udpFd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (udpFd < 0) {
            close(packetFd);
            push("PACKET_RELAY_ERROR\tUDP socket creation failed");
            return false;
        }

        sockaddr_in remote{};
        remote.sin_family = AF_INET;
        remote.sin_port = htons(static_cast<uint16_t>(port));
        remote.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(udpFd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) != 0) {
            close(udpFd);
            close(packetFd);
            push("PACKET_RELAY_ERROR\tUDP loopback connect failed");
            return false;
        }

        // Do not publish a usable upstream until the Rust packet listener has
        // accepted the peer and acknowledged the private IPC protocol.
        const uint8_t helloMagic[] = {0x00, 'M', 'S', 'O', 'V', 'P', 'N', '1'};
        const uint8_t ackMagic[] = {0x00, 'M', 'S', 'A', 'C', 'K'};
        std::vector<uint8_t> hello(token.begin(), token.end());
        hello.insert(hello.end(), helloMagic, helloMagic + sizeof(helloMagic));
        std::vector<uint8_t> expectedAck(token.begin(), token.end());
        expectedAck.insert(expectedAck.end(), ackMagic, ackMagic + sizeof(ackMagic));
        if (send(udpFd, hello.data(), hello.size(), 0) != static_cast<ssize_t>(hello.size())) {
            close(udpFd);
            close(packetFd);
            push("PACKET_RELAY_ERROR\tUDP hello send failed");
            return false;
        }
        pollfd handshake{};
        handshake.fd = udpFd;
        handshake.events = POLLIN;
        const int handshakeReady = poll(&handshake, 1, 2000);
        uint8_t ack[64]{};
        const ssize_t ackLength = handshakeReady > 0 ? recv(udpFd, ack, sizeof(ack), 0) : -1;
        if (ackLength != static_cast<ssize_t>(expectedAck.size()) ||
            std::memcmp(ack, expectedAck.data(), expectedAck.size()) != 0) {
            close(udpFd);
            close(packetFd);
            push("PACKET_RELAY_ERROR\tpacket listener handshake failed");
            return false;
        }

        const int udpFlags = fcntl(udpFd, F_GETFL, 0);
        const int packetFlags = fcntl(packetFd, F_GETFL, 0);
        if (udpFlags < 0 || packetFlags < 0 ||
            fcntl(udpFd, F_SETFL, udpFlags | O_NONBLOCK) != 0 ||
            fcntl(packetFd, F_SETFL, packetFlags | O_NONBLOCK) != 0) {
            close(udpFd);
            close(packetFd);
            push("PACKET_RELAY_ERROR\tfailed to configure nonblocking packet endpoints");
            return false;
        }

        {
            std::lock_guard<std::mutex> guard(tunMutex_);
            if (stackFd_ < 0 || tunClosing_) {
                close(udpFd);
                close(packetFd);
                push("PACKET_RELAY_ERROR\tTUN endpoint was torn down during handshake");
                return false;
            }
            relayRunning_.store(true);
            relayWorker_ = std::thread([this, packetFd, udpFd, token]() {
            constexpr size_t MAX_QUEUED_PACKETS = 128;
            std::deque<std::vector<uint8_t>> toStack;
            std::deque<std::vector<uint8_t>> toOpenVpn;
            uint8_t buffer[65535];
            uint64_t dropped = 0;

            while (relayRunning_.load()) {
                pollfd fds[2]{};
                fds[0].fd = packetFd;
                fds[0].events = POLLIN | (toOpenVpn.empty() ? 0 : POLLOUT);
                fds[1].fd = udpFd;
                fds[1].events = POLLIN | (toStack.empty() ? 0 : POLLOUT);

                const int ready = poll(fds, 2, 100);
                if (ready < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (ready == 0) continue;

                // OpenVPN -> Aether smoltcp.
                if (fds[0].revents & POLLIN) {
                    const ssize_t length = recv(packetFd, buffer, sizeof(buffer), 0);
                    if (length > 0) {
                        if (toStack.size() < MAX_QUEUED_PACKETS) {
                            std::vector<uint8_t> framed(token.begin(), token.end());
                            framed.insert(framed.end(), buffer, buffer + length);
                            toStack.emplace_back(std::move(framed));
                        } else {
                            ++dropped;
                        }
                    } else if (length < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        break;
                    }
                }

                // Aether smoltcp -> OpenVPN.
                if (fds[1].revents & POLLIN) {
                    const ssize_t length = recv(udpFd, buffer, sizeof(buffer), 0);
                    if (length > static_cast<ssize_t>(token.size()) &&
                        std::memcmp(buffer, token.data(), token.size()) == 0) {
                        const uint8_t *packet = buffer + token.size();
                        const size_t packetLength = static_cast<size_t>(length) - token.size();
                        if (((packet[0] >> 4) == 4 || (packet[0] >> 4) == 6) &&
                            toOpenVpn.size() < MAX_QUEUED_PACKETS) {
                            toOpenVpn.emplace_back(packet, packet + packetLength);
                        } else {
                            ++dropped;
                        }
                    } else if (length < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        break;
                    }
                }

                if ((fds[1].revents & POLLOUT) && !toStack.empty()) {
                    const auto &packet = toStack.front();
                    const ssize_t sent = send(udpFd, packet.data(), packet.size(), 0);
                    if (sent == static_cast<ssize_t>(packet.size())) toStack.pop_front();
                    else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
                }

                if ((fds[0].revents & POLLOUT) && !toOpenVpn.empty()) {
                    const auto &packet = toOpenVpn.front();
                    const ssize_t sent = send(packetFd, packet.data(), packet.size(), MSG_NOSIGNAL);
                    if (sent == static_cast<ssize_t>(packet.size())) toOpenVpn.pop_front();
                    else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
                }

                if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
                if (fds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
            }

            close(udpFd);
            close(packetFd);
            relayRunning_.store(false);
            if (dropped > 0) push("PACKET_RELAY_DROPPED\t" + std::to_string(dropped));
            push("PACKET_RELAY_STOPPED");
            });
        }
        push("PACKET_RELAY_STARTED");
        return true;
    }

    void stop_packet_relay() {
        relayRunning_.store(false);
        if (relayWorker_.joinable()) relayWorker_.join();
    }

    std::string tunnel_config() {
        std::lock_guard<std::mutex> guard(tunMutex_);
        std::string ipv4, ipv6, gateway4, gateway6, dns;
        for (const auto &address : addresses_) {
            const std::string value = address.address + "/" + std::to_string(address.prefix);
            if (address.ipv6) {
                if (ipv6.empty()) { ipv6 = value; gateway6 = address.gateway; }
            } else if (ipv4.empty()) {
                ipv4 = value; gateway4 = address.gateway;
            }
        }
        for (const auto &server : dnsServers_) {
            if (!dns.empty()) dns += ",";
            dns += server;
        }
        return "ipv4=" + ipv4 + ";ipv6=" + ipv6 + ";gateway4=" + gateway4 +
               ";gateway6=" + gateway6 + ";mtu=" + std::to_string(mtu_) +
               ";dns=" + dns + ";default4=" + (default4_ ? "1" : "0") +
               ";default6=" + (default6_ ? "1" : "0");
    }

    std::string poll_event() {
        std::lock_guard<std::mutex> guard(eventMutex_);
        if (events_.empty()) return {};
        std::string value = std::move(events_.front());
        events_.pop_front();
        return value;
    }

    void shutdown() {
        stop_packet_relay();
        stop();
        if (worker_.joinable()) worker_.join();
        close_stack_endpoint();
    }

    bool socket_protect(openvpn_io::detail::socket_type socket,
                        std::string remote,
                        bool ipv6) override {
        (void)remote;
        (void)ipv6;
        EnvScope scope;
        JNIEnv *env = scope.get();
        if (!env || !service_ || !protectMethod_) return false;
        const jboolean protectedSocket =
            env->CallBooleanMethod(service_, protectMethod_, static_cast<jint>(socket));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            return false;
        }
        return protectedSocket == JNI_TRUE;
    }

    bool pause_on_connection_timeout() override { return false; }

    void event(const openvpn::ClientAPI::Event &event) override {
        push(std::string(event.error ? "ERROR" : "EVENT") + "\t" +
             event.name + "\t" + event.info);
    }

    void acc_event(const openvpn::ClientAPI::AppCustomControlMessageEvent &event) override {
        push("CONTROL\t" + event.protocol + "\t" + event.payload);
    }

    void log(const openvpn::ClientAPI::LogInfo &) override {
        // OpenVPN log text is intentionally not forwarded: it can contain
        // profile-derived endpoint and authentication diagnostics.
    }

    void external_pki_cert_request(openvpn::ClientAPI::ExternalPKICertRequest &request) override {
        request.error = true;
        request.errorText = "External PKI is not implemented by MadShield yet";
    }

    void external_pki_sign_request(openvpn::ClientAPI::ExternalPKISignRequest &request) override {
        request.error = true;
        request.errorText = "External PKI signing is not implemented by MadShield yet";
    }

    // OpenVPN's TunBuilder API configures a private userspace packet interface.
    bool tun_builder_new() override {
        std::lock_guard<std::mutex> guard(tunMutex_);
        addresses_.clear();
        dnsServers_.clear();
        mtu_ = 1400;
        default4_ = false;
        default6_ = false;
        tunClosing_ = true;
        return true;
    }
    bool tun_builder_set_layer(int layer) override { return layer == 3; }
    bool tun_builder_set_remote_address(const std::string &, bool) override { return true; }
    bool tun_builder_add_address(const std::string &address, int prefix,
                                 const std::string &gateway, bool ipv6, bool) override {
        std::lock_guard<std::mutex> guard(tunMutex_);
        addresses_.push_back({address, prefix, gateway, ipv6});
        return true;
    }
    bool tun_builder_set_route_metric_default(int) override { return true; }
    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int) override {
        std::lock_guard<std::mutex> guard(tunMutex_);
        default4_ = default4_ || ipv4;
        default6_ = default6_ || ipv6;
        return true;
    }
    bool tun_builder_add_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_exclude_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_set_dns_options(const openvpn::DnsOptions &dns) override {
        std::lock_guard<std::mutex> guard(tunMutex_);
        dnsServers_.clear();
        for (const auto &entry : dns.servers) {
            for (const auto &address : entry.second.addresses) {
                std::string value = address.address;
                if (address.port != 0) {
                    if (value.find(':') != std::string::npos) value = "[" + value + "]";
                    value += ":" + std::to_string(address.port);
                }
                dnsServers_.push_back(std::move(value));
            }
        }
        return true;
    }
    bool tun_builder_set_mtu(int mtu) override {
        if (mtu == 0) return true;
        if (mtu < 576 || mtu > 9000) return false;
        std::lock_guard<std::mutex> guard(tunMutex_);
        mtu_ = mtu;
        return true;
    }
    bool tun_builder_set_session_name(const std::string &) override { return true; }
    bool tun_builder_add_proxy_bypass(const std::string &) override { return true; }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return false; }
    bool tun_builder_set_proxy_http(const std::string &, int) override { return false; }
    bool tun_builder_set_proxy_https(const std::string &, int) override { return false; }
    bool tun_builder_add_wins_server(const std::string &) override { return true; }
    bool tun_builder_set_allow_family(int, bool) override { return true; }
    bool tun_builder_set_allow_local_dns(bool) override { return true; }
    bool tun_builder_persist() override { return false; }
    std::vector<std::string> tun_builder_get_local_networks(bool) override { return {}; }

    int tun_builder_establish() override {
        std::lock_guard<std::mutex> guard(tunMutex_);
        if (stackFd_ >= 0 || openvpnFd_ >= 0) return -1;
        int pair[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) {
            push(std::string("TUN_ERROR\t socketpair failed: ") + std::strerror(errno));
            return -1;
        }
        // OpenVPN owns pair[0] after this return. Aether's smoltcp packet
        // relay owns pair[1], which is deliberately not the Android TUN FD.
        openvpnFd_ = pair[0];
        stackFd_ = pair[1];
        tunClosing_ = false;
        push("PACKET_ENDPOINT_READY");
        return openvpnFd_;
    }

    void tun_builder_establish_lite() override {}
    void tun_builder_teardown(bool) override {
        {
            std::lock_guard<std::mutex> guard(tunMutex_);
            tunClosing_ = true;
        }
        stop_packet_relay();
        close_stack_endpoint();
    }

private:
    void push(std::string event) {
        std::lock_guard<std::mutex> guard(eventMutex_);
        if (events_.size() >= 128) events_.pop_front();
        events_.push_back(std::move(event));
    }

    struct TunnelAddress {
        std::string address;
        int prefix;
        std::string gateway;
        bool ipv6;
    };

    void close_stack_endpoint() {
        std::lock_guard<std::mutex> guard(tunMutex_);
        tunClosing_ = true;
        if (stackFd_ >= 0) close(stackFd_);
        stackFd_ = -1;
        // openvpnFd_ is owned by OpenVPN's Tun implementation after establish.
        openvpnFd_ = -1;
    }

    jobject service_ = nullptr;
    jmethodID protectMethod_ = nullptr;
    std::thread worker_;
    std::mutex stateMutex_;
    bool started_ = false;
    std::mutex tunMutex_;
    int openvpnFd_ = -1;
    int stackFd_ = -1;
    std::vector<TunnelAddress> addresses_;
    std::vector<std::string> dnsServers_;
    int mtu_ = 1400;
    bool tunClosing_ = true;
    bool default4_ = false;
    bool default6_ = false;
    std::atomic<bool> relayRunning_{false};
    std::thread relayWorker_;
    std::mutex eventMutex_;
    std::deque<std::string> events_;
};

MadShieldOpenVPN *from_handle(jlong handle) {
    return reinterpret_cast<MadShieldOpenVPN *>(static_cast<intptr_t>(handle));
}
} // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
    g_vm = vm;
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_madshield_app_core_OpenVpn3Native_nativeCreate(JNIEnv *env, jclass, jobject service) {
    try {
        return static_cast<jlong>(reinterpret_cast<intptr_t>(new MadShieldOpenVPN(env, service)));
    } catch (const std::exception &e) {
        __android_log_print(ANDROID_LOG_ERROR, TAG, "nativeCreate: %s", e.what());
        return 0;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_madshield_app_core_OpenVpn3Native_nativeStart(JNIEnv *env, jclass, jlong handle,
                                                        jstring profile, jstring username,
                                                        jstring password) {
    auto *session = from_handle(handle);
    if (!session || !profile) return JNI_FALSE;
    const char *p = env->GetStringUTFChars(profile, nullptr);
    const char *u = username ? env->GetStringUTFChars(username, nullptr) : "";
    const char *pw = password ? env->GetStringUTFChars(password, nullptr) : "";
    if (!p) return JNI_FALSE;
    const bool ok = session->start(p, u ? u : "", pw ? pw : "");
    env->ReleaseStringUTFChars(profile, p);
    if (username && u) env->ReleaseStringUTFChars(username, u);
    if (password && pw) env->ReleaseStringUTFChars(password, pw);
    return ok ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jint JNICALL
Java_com_madshield_app_core_OpenVpn3Native_nativeGetPacketFd(JNIEnv *, jclass, jlong handle) {
    auto *session = from_handle(handle);
    return session ? session->packet_fd() : -1;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_madshield_app_core_OpenVpn3Native_nativeGetTunnelConfig(JNIEnv *env, jclass, jlong handle) {
    auto *session = from_handle(handle);
    if (!session) return nullptr;
    const std::string value = session->tunnel_config();
    return env->NewStringUTF(value.c_str());
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_madshield_app_core_OpenVpn3Native_nativeAttachPacketRelay(JNIEnv *env, jclass, jlong handle, jint port, jstring packetToken) {
    auto *session = from_handle(handle);
    if (!session || !packetToken) return JNI_FALSE;
    const char *chars = env->GetStringUTFChars(packetToken, nullptr);
    if (!chars) return JNI_FALSE;
    const std::string token(chars);
    env->ReleaseStringUTFChars(packetToken, chars);
    return session->attach_packet_relay(port, token) ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_madshield_app_core_OpenVpn3Native_nativePollEvent(JNIEnv *env, jclass, jlong handle) {
    auto *session = from_handle(handle);
    if (!session) return nullptr;
    const std::string value = session->poll_event();
    return value.empty() ? nullptr : env->NewStringUTF(value.c_str());
}

extern "C" JNIEXPORT void JNICALL
Java_com_madshield_app_core_OpenVpn3Native_nativeStop(JNIEnv *, jclass, jlong handle) {
    if (auto *session = from_handle(handle)) session->shutdown();
}

extern "C" JNIEXPORT void JNICALL
Java_com_madshield_app_core_OpenVpn3Native_nativeDestroy(JNIEnv *, jclass, jlong handle) {
    delete from_handle(handle);
}
