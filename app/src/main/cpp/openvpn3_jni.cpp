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
#include <unistd.h>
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
        return stackFd_ >= 0 ? dup(stackFd_) : -1;
    }

    std::string poll_event() {
        std::lock_guard<std::mutex> guard(eventMutex_);
        if (events_.empty()) return {};
        std::string value = std::move(events_.front());
        events_.pop_front();
        return value;
    }

    void shutdown() {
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
    bool tun_builder_new() override { return true; }
    bool tun_builder_set_layer(int layer) override { return layer == 3; }
    bool tun_builder_set_remote_address(const std::string &, bool) override { return true; }
    bool tun_builder_add_address(const std::string &, int, const std::string &, bool, bool) override { return true; }
    bool tun_builder_set_route_metric_default(int) override { return true; }
    bool tun_builder_reroute_gw(bool, bool, unsigned int) override { return true; }
    bool tun_builder_add_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_exclude_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_set_dns_options(const openvpn::DnsOptions &) override { return true; }
    bool tun_builder_set_mtu(int mtu) override { return mtu >= 576 && mtu <= 9000; }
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
        // OpenVPN owns pair[0] after this return. MadShield's future lwIP
        // adapter owns pair[1], which is deliberately not the Android TUN FD.
        openvpnFd_ = pair[0];
        stackFd_ = pair[1];
        push("PACKET_ENDPOINT_READY");
        return openvpnFd_;
    }

    void tun_builder_establish_lite() override {}
    void tun_builder_teardown(bool) override { close_stack_endpoint(); }

private:
    void push(std::string event) {
        std::lock_guard<std::mutex> guard(eventMutex_);
        if (events_.size() >= 128) events_.pop_front();
        events_.push_back(std::move(event));
    }

    void close_stack_endpoint() {
        std::lock_guard<std::mutex> guard(tunMutex_);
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
