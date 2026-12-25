#include "vigine/crypto/tls.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/prov_ssl.h>
#include <openssl/safestack.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#if defined(_WIN32)
#include <windows.h>
#include <wincrypt.h>
#else
#include <cerrno>
#include <csignal>
#include <ctime>
#include <sys/stat.h>
#ifdef __APPLE__
#include <sys/socket.h>
#endif
#endif

namespace vigine::crypto
{

ITlsStream::~ITlsStream() = default;

namespace
{

struct TlsState
{
    SSL_CTX *ctx{nullptr};
    SSL *ssl{nullptr};
    bool ok{false};
    std::string reason;

    TlsState()                            = default;
    TlsState(const TlsState &)            = delete;
    TlsState(TlsState &&)                 = delete;
    TlsState &operator=(const TlsState &) = delete;
    TlsState &operator=(TlsState &&)      = delete;

    ~TlsState()
    {
        if (ssl != nullptr)
            SSL_free(ssl);
        if (ctx != nullptr)
            SSL_CTX_free(ctx);
    }
};

class TlsStream final : public ITlsStream
{
  public:
    explicit TlsStream(std::unique_ptr<TlsState> state) noexcept : _state(std::move(state)) {}

    bool ok() const noexcept override { return _state && _state->ok; }
    const std::string &failureReason() const noexcept override;
    bool writeAll(std::span<const std::byte> data) noexcept override;
    bool readExact(std::span<std::byte> data) noexcept override;
    void shutdown() noexcept override;

  private:
    std::unique_ptr<TlsState> _state;
};

// POSIX file descriptors fit in int and SSL_set_fd takes int, so this narrowing
// is correct on the implemented macOS/Linux target. A Windows SOCKET is a
// UINT_PTR that can exceed INT_MAX; the Windows TLS backend is a follow-on and
// must convert the handle deliberately rather than reuse this helper.
int nativeFd(std::uintptr_t handle) noexcept
{
    return static_cast<int>(static_cast<std::intptr_t>(handle));
}

// macOS turns the signal off per socket; the other systems hold it back around each write instead.
// macOS refuses it for a socket whose other end is gone: a write there would end the program.
[[nodiscard]] bool keepSigpipeOff(int descriptor) noexcept
{
#ifdef __APPLE__
    const int on = 1;
    return ::setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) == 0;
#else
    (void)descriptor;
    return true;
#endif
}

// No path comes from the OpenSSL build: its OPENSSLDIR names the folder it was configured in.
std::size_t countStoreCerts(X509_STORE *store)
{
    STACK_OF(X509_OBJECT) *objects = X509_STORE_get0_objects(store);
    return static_cast<std::size_t>(sk_X509_OBJECT_num(objects));
}

#if defined(_WIN32)
std::size_t loadPlatformRoots(X509_STORE *store)
{
    HCERTSTORE system = CertOpenSystemStoreA(0, "ROOT");
    if (system == nullptr)
        return 0;
    std::size_t added = 0;
    for (PCCERT_CONTEXT context = CertEnumCertificatesInStore(system, nullptr); context != nullptr;
         context = CertEnumCertificatesInStore(system, context))
    {
        const unsigned char *der = context->pbCertEncoded;
        X509 *certificate        = d2i_X509(nullptr, &der, static_cast<long>(context->cbCertEncoded));
        if (certificate == nullptr)
            continue;
        if (X509_STORE_add_cert(store, certificate) == 1)
            ++added;
        X509_free(certificate);
    }
    CertCloseStore(system, 0);
    return added;
}
#else
std::size_t loadPlatformRoots(X509_STORE *store)
{
    static const char *const bundles[] = {
        "/etc/ssl/cert.pem", // macOS keeps this current from the keychain's anchors
        "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu
        "/etc/pki/tls/certs/ca-bundle.crt",   // Fedora, RHEL
    };
    for (const char *bundle : bundles)
    {
        struct stat info{};
        if (::stat(bundle, &info) != 0)
            continue;
        if (X509_STORE_load_file(store, bundle) == 1 && countStoreCerts(store) > 0)
            return countStoreCerts(store);
    }
    return 0;
}
#endif

// Fills the store from the override file when given, else from the platform's roots.
bool loadTrust(X509_STORE *store, std::string_view trustedRootsFile, std::string &reason)
{
    if (!trustedRootsFile.empty())
    {
        const std::string path(trustedRootsFile);
        if (X509_STORE_load_file(store, path.c_str()) != 1 || countStoreCerts(store) == 0)
        {
            reason = "no certificate could be read from the trusted roots file " + path;
            return false;
        }
        return true;
    }
    if (loadPlatformRoots(store) == 0)
    {
        reason = "no system root certificates could be loaded";
        return false;
    }
    return true;
}

bool addPinnedCert(X509_STORE *store, std::string_view pem)
{
    BIO *bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    X509 *trusted = (bio != nullptr) ? PEM_read_bio_X509(bio, nullptr, nullptr, nullptr) : nullptr;
    if (trusted != nullptr)
    {
        X509_STORE_add_cert(store, trusted);
        X509_free(trusted);
    }
    if (bio != nullptr)
        BIO_free(bio);
    return trusted != nullptr;
}

// `what` with the last word OpenSSL said about it, when it said any.
std::string withLibraryReason(const std::string &what)
{
    const unsigned long code = ERR_peek_last_error();
    return code == 0 ? what : what + ": " + ERR_error_string(code, nullptr);
}

std::string handshakeFailure(SSL *ssl)
{
    const long verify = SSL_get_verify_result(ssl);
    if (verify != X509_V_OK)
        return std::string("certificate verification failed: ") +
               X509_verify_cert_error_string(verify);
    return withLibraryReason("TLS handshake failed");
}

// The end that refuses: a reason found nearer to the cause stays.
std::unique_ptr<ITlsStream> refused(std::unique_ptr<TlsState> state, const std::string &why)
{
    if (state->reason.empty())
        state->reason = withLibraryReason(why);
    return std::make_unique<TlsStream>(std::move(state));
}

bool useCertificate(SSL_CTX *ctx, std::string_view pem)
{
    BIO *bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    X509 *certificate =
        (bio != nullptr) ? PEM_read_bio_X509(bio, nullptr, nullptr, nullptr) : nullptr;
    const bool used = certificate != nullptr && SSL_CTX_use_certificate(ctx, certificate) == 1;
    if (certificate != nullptr)
        X509_free(certificate);
    if (bio != nullptr)
        BIO_free(bio);
    return used;
}

// A key that belongs to another certificate than the one in use is refused.
bool useKey(SSL_CTX *ctx, std::string_view pem)
{
    BIO *bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    EVP_PKEY *key =
        (bio != nullptr) ? PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr) : nullptr;
    const bool used = key != nullptr && SSL_CTX_use_PrivateKey(ctx, key) == 1 &&
                      SSL_CTX_check_private_key(ctx) == 1;
    if (key != nullptr)
        EVP_PKEY_free(key);
    if (bio != nullptr)
        BIO_free(bio);
    return used;
}

void describeCertificate(X509 *certificate, EVP_PKEY *pkey, const std::string &host)
{
    X509_set_version(certificate, 2); // X.509 v3
    ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1);
    X509_gmtime_adj(X509_getm_notBefore(certificate), 0);
    X509_gmtime_adj(X509_getm_notAfter(certificate), 60L * 60 * 24 * 365);
    X509_set_pubkey(certificate, pkey);

    X509_NAME *subject = X509_get_subject_name(certificate);
    // MBSTRING_ASC is OpenSSL's own macro (MBSTRING_FLAG | 1): its value is fixed by OpenSSL.
    constexpr int kAsciiText = MBSTRING_ASC; // NOLINT(bugprone-signed-bitwise)
    X509_NAME_add_entry_by_txt(subject, "CN", kAsciiText,
                               reinterpret_cast<const unsigned char *>(host.c_str()), -1, -1, 0);
    X509_set_issuer_name(certificate, subject); // self-signed: issuer == subject

    // Modern verifiers match the hostname against subjectAltName, not CN.
    X509V3_CTX v3ctx;
    X509V3_set_ctx(&v3ctx, certificate, certificate, nullptr, nullptr, 0);
    const std::string san = "DNS:" + host;
    if (X509_EXTENSION *ext =
            X509V3_EXT_conf_nid(nullptr, &v3ctx, NID_subject_alt_name, san.c_str()))
    {
        X509_add_ext(certificate, ext, -1);
        X509_EXTENSION_free(ext);
    }
}

void writePem(X509 *certificate, EVP_PKEY *pkey, std::string &certPem, std::string &keyPem)
{
    BIO *certBio = BIO_new(BIO_s_mem());
    BIO *keyBio  = BIO_new(BIO_s_mem());
    if (certBio != nullptr && keyBio != nullptr && PEM_write_bio_X509(certBio, certificate) == 1 &&
        PEM_write_bio_PrivateKey(keyBio, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1)
    {
        char *certData     = nullptr;
        const long certLen = BIO_get_mem_data(certBio, &certData);
        char *keyData      = nullptr;
        const long keyLen  = BIO_get_mem_data(keyBio, &keyData);
        if (certData != nullptr && certLen > 0 && keyData != nullptr && keyLen > 0)
        {
            certPem.assign(certData, static_cast<std::size_t>(certLen));
            keyPem.assign(keyData, static_cast<std::size_t>(keyLen));
        }
        // The key BIO buffer held the unencrypted private key; wipe it.
        if (keyData != nullptr && keyLen > 0)
            OPENSSL_cleanse(keyData, static_cast<std::size_t>(keyLen));
    }

    if (certBio != nullptr)
        BIO_free(certBio);
    if (keyBio != nullptr)
        BIO_free(keyBio);
}

/* A write into a connection the peer has closed raises SIGPIPE, which ends the whole process. macOS
   turns that off per socket; elsewhere the signal is held back for this thread while the write runs,
   and the one it raised is taken off again, so the write just fails. */
class SigpipeHeldBack
{
public:
    SigpipeHeldBack()
    {
#if !defined(_WIN32) && !defined(__APPLE__)
        sigemptyset(&_pipeSignal);
        sigaddset(&_pipeSignal, SIGPIPE);
        sigset_t pending;
        sigpending(&pending);
        _alreadyPending = sigismember(&pending, SIGPIPE) == 1;
        pthread_sigmask(SIG_BLOCK, &_pipeSignal, &_previous);
#endif
    }

    ~SigpipeHeldBack()
    {
#if !defined(_WIN32) && !defined(__APPLE__)
        const int savedError = errno;
        if (!_alreadyPending)
        {
            const timespec noWait{};
            while (sigtimedwait(&_pipeSignal, nullptr, &noWait) == -1 && errno == EINTR)
            {
            }
        }
        pthread_sigmask(SIG_SETMASK, &_previous, nullptr);
        errno = savedError;
#endif
    }

    SigpipeHeldBack(const SigpipeHeldBack &)            = delete;
    SigpipeHeldBack &operator=(const SigpipeHeldBack &) = delete;

private:
#if !defined(_WIN32) && !defined(__APPLE__)
    sigset_t _pipeSignal{};
    sigset_t _previous{};
    bool _alreadyPending{false};
#endif
};

} // namespace

SelfSignedCert generateSelfSignedCert(std::string_view hostname)
{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(2048));
    if (pkey == nullptr)
        return SelfSignedCert{};

    X509 *certificate = X509_new();
    if (certificate == nullptr)
    {
        EVP_PKEY_free(pkey);
        return SelfSignedCert{};
    }

    describeCertificate(certificate, pkey, std::string(hostname));

    if (X509_sign(certificate, pkey, EVP_sha256()) == 0)
    {
        X509_free(certificate);
        EVP_PKEY_free(pkey);
        return SelfSignedCert{}; // an unsigned cert is unusable -- honour the empty-on-failure contract
    }

    std::string certPem;
    std::string keyPem;
    writePem(certificate, pkey, certPem, keyPem);
    X509_free(certificate);
    EVP_PKEY_free(pkey);
    return SelfSignedCert{std::move(certPem), std::move(keyPem)};
}

std::unique_ptr<ITlsStream> connectTlsClient(std::uintptr_t connectedSocket,
                                             std::string_view expectedHostname,
                                             std::string_view trustedCertPem,
                                             std::string_view trustedRootsFile)
{
    auto state = std::make_unique<TlsState>();
    ERR_clear_error();

    // An empty expected hostname cannot be verified; refuse rather than fall
    // through to accepting any chain-valid certificate.
    const std::string host(expectedHostname);
    if (host.empty())
        return refused(std::move(state), "no host name was given to check the certificate against");

    state->ctx = SSL_CTX_new(TLS_client_method());
    if (state->ctx == nullptr)
        return refused(std::move(state), "the TLS context could not be made");

    if (SSL_CTX_set_min_proto_version(state->ctx, TLS1_3_VERSION) != 1)
        return refused(std::move(state), "TLS 1.3 could not be required");

    X509_STORE *store = SSL_CTX_get_cert_store(state->ctx);
    if (!trustedCertPem.empty())
    {
        // A pin was requested but did not parse -- do not silently trust nothing.
        if (!addPinnedCert(store, trustedCertPem))
            return refused(std::move(state), "the pinned certificate could not be parsed");
    } else if (!loadTrust(store, trustedRootsFile, state->reason))
    {
        return refused(std::move(state), "no trusted certificate could be loaded");
    }
    SSL_CTX_set_verify(state->ctx, SSL_VERIFY_PEER, nullptr);

    state->ssl = SSL_new(state->ctx);
    if (state->ssl == nullptr)
        return refused(std::move(state), "the TLS connection could not be made");

    if (!keepSigpipeOff(nativeFd(connectedSocket)))
        return refused(std::move(state), "the other end has closed the connection");
    SSL_set_fd(state->ssl, nativeFd(connectedSocket));
    // Without the SNI name the server may present another vhost's certificate.
    if (SSL_set_tlsext_host_name(state->ssl, host.c_str()) != 1)
        return refused(std::move(state), "the host name could not be asked for");
    SSL_set_hostflags(state->ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    // Arming hostname verification MUST succeed; otherwise the peer certificate
    // would be chain-checked but never matched against the expected hostname.
    if (SSL_set1_host(state->ssl, host.c_str()) != 1)
        return refused(std::move(state), "the host name could not be checked");

    ERR_clear_error();
    {
        const SigpipeHeldBack heldBack;
        state->ok = (SSL_connect(state->ssl) == 1);
    }
    if (!state->ok)
        state->reason = handshakeFailure(state->ssl);
    return std::make_unique<TlsStream>(std::move(state));
}

std::size_t tlsSystemRootCount()
{
    X509_STORE *store = X509_STORE_new();
    if (store == nullptr)
        return 0;
    const std::size_t count = loadPlatformRoots(store);
    X509_STORE_free(store);
    return count;
}

std::unique_ptr<ITlsStream> acceptTlsServer(std::uintptr_t connectedSocket,
                                            std::string_view certPem, std::string_view keyPem)
{
    auto state = std::make_unique<TlsState>();
    ERR_clear_error();
    state->ctx = SSL_CTX_new(TLS_server_method());
    if (state->ctx == nullptr)
        return refused(std::move(state), "the TLS context could not be made");
    if (SSL_CTX_set_min_proto_version(state->ctx, TLS1_3_VERSION) != 1)
        return refused(std::move(state), "TLS 1.3 could not be required");
    if (!useCertificate(state->ctx, certPem))
        return refused(std::move(state), "the server's certificate could not be used");
    if (!useKey(state->ctx, keyPem))
        return refused(std::move(state), "the server's key could not be used with its certificate");

    state->ssl = SSL_new(state->ctx);
    if (state->ssl == nullptr)
        return refused(std::move(state), "the TLS connection could not be made");
    if (!keepSigpipeOff(nativeFd(connectedSocket)))
        return refused(std::move(state), "the other end has closed the connection");
    SSL_set_fd(state->ssl, nativeFd(connectedSocket));
    {
        const SigpipeHeldBack heldBack;
        state->ok = (SSL_accept(state->ssl) == 1);
    }
    if (!state->ok)
        state->reason = handshakeFailure(state->ssl);
    return std::make_unique<TlsStream>(std::move(state));
}

const std::string &TlsStream::failureReason() const noexcept
{
    static const std::string none;
    return _state ? _state->reason : none;
}

bool TlsStream::writeAll(std::span<const std::byte> data) noexcept
{
    if (!ok())
        return false;
    const SigpipeHeldBack heldBack;
    std::size_t offset = 0;
    while (offset < data.size())
    {
        const int written =
            SSL_write(_state->ssl, data.data() + offset, static_cast<int>(data.size() - offset));
        if (written <= 0)
            return false;
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

bool TlsStream::readExact(std::span<std::byte> data) noexcept
{
    if (!ok())
        return false;
    const SigpipeHeldBack heldBack;
    std::size_t offset = 0;
    while (offset < data.size())
    {
        const int read =
            SSL_read(_state->ssl, data.data() + offset, static_cast<int>(data.size() - offset));
        if (read <= 0)
            return false;
        offset += static_cast<std::size_t>(read);
    }
    return true;
}

void TlsStream::shutdown() noexcept
{
    if (!ok())
        return;
    const SigpipeHeldBack heldBack;
    SSL_shutdown(_state->ssl);
}

} // namespace vigine::crypto
