#include "vigine/crypto/tls.h"
#include <vigine/unittest/unittest.h>

#include <array>
#include <csignal> // IWYU pragma: keep
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <unistd.h>
#endif

using vigine::crypto::generateSelfSignedCert;
using vigine::crypto::SelfSignedCert;
using vigine::crypto::acceptTlsServer;
using vigine::crypto::connectTlsClient;
using vigine::crypto::tlsSystemRootCount;

namespace
{
std::vector<std::byte> bytesOf(std::string_view text)
{
    std::vector<std::byte> out;
    for (char character : text)
        out.push_back(static_cast<std::byte>(character));
    return out;
}

struct SocketPair
{
    std::uintptr_t first  = 0;
    std::uintptr_t second = 0;
    bool connected        = false;
};

#if defined(_WIN32)
SocketPair makeSocketPair()
{
    static const bool winsockStarted = [] {
        WSADATA data;
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    SocketPair pair;
    if (!winsockStarted)
        return pair;

    SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET)
        return pair;
    sockaddr_in address{};
    address.sin_family      = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port        = 0;
    int addressSize         = sizeof(address);
    SOCKET client           = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET accepted         = INVALID_SOCKET;
    if (client != INVALID_SOCKET && ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0
        && ::listen(listener, 1) == 0
        && ::getsockname(listener, reinterpret_cast<sockaddr *>(&address), &addressSize) == 0
        && ::connect(client, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0)
        accepted = ::accept(listener, nullptr, nullptr);
    ::closesocket(listener);
    if (accepted == INVALID_SOCKET)
    {
        if (client != INVALID_SOCKET)
            ::closesocket(client);
        return pair;
    }
    pair.first     = static_cast<std::uintptr_t>(accepted);
    pair.second    = static_cast<std::uintptr_t>(client);
    pair.connected = true;
    return pair;
}

void closeSocket(std::uintptr_t handle)
{
    ::closesocket(static_cast<SOCKET>(handle));
}
#else
SocketPair makeSocketPair()
{
    int descriptors[2] = {-1, -1};
    SocketPair pair;
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, descriptors) != 0)
        return pair;
    pair.first     = static_cast<std::uintptr_t>(descriptors[0]);
    pair.second    = static_cast<std::uintptr_t>(descriptors[1]);
    pair.connected = true;
    return pair;
}

void closeSocket(std::uintptr_t handle)
{
    ::close(static_cast<int>(handle));
}
#endif
} // namespace

VIGINE_TEST(Tls, ClientServerRoundTripWithSelfSignedCert)
{
    const SelfSignedCert cert = generateSelfSignedCert("localhost");
    VIGINE_ASSERT_FALSE(cert.certPem().empty());
    VIGINE_ASSERT_FALSE(cert.keyPem().empty());

    const SocketPair sockets = makeSocketPair();
    VIGINE_ASSERT_TRUE(sockets.connected);

    bool serverOk = false;
    std::vector<std::byte> serverReceived;
    std::thread server([&] {
        const auto stream = acceptTlsServer(sockets.first, cert.certPem(), cert.keyPem());
        serverOk = stream->ok();
        if (serverOk)
        {
            std::array<std::byte, 5> buffer{};
            if (stream->readExact(buffer))
                serverReceived.assign(buffer.begin(), buffer.end());
            (void)stream->writeAll(bytesOf("pong"));
        }
    });

    const auto client = connectTlsClient(sockets.second, "localhost", cert.certPem());
    VIGINE_EXPECT_TRUE(client->ok());
    if (client->ok())
    {
        VIGINE_EXPECT_TRUE(client->writeAll(bytesOf("hello")));
        std::array<std::byte, 4> reply{};
        VIGINE_EXPECT_TRUE(client->readExact(reply));
        VIGINE_EXPECT_EQ(std::string(reinterpret_cast<const char *>(reply.data()), reply.size()), "pong");
    }

    server.join();
    VIGINE_EXPECT_TRUE(serverOk);
    VIGINE_EXPECT_EQ(serverReceived, bytesOf("hello"));

    closeSocket(sockets.first);
    closeSocket(sockets.second);
}

// A write into a connection the peer has closed fails; it does not end the process with SIGPIPE.
VIGINE_TEST(Tls, AWriteIntoAClosedConnectionFailsWithoutEndingTheProcess)
{
    const SelfSignedCert cert = generateSelfSignedCert("localhost");
    const SocketPair sockets  = makeSocketPair();
    VIGINE_ASSERT_TRUE(sockets.connected);

    std::thread server([&] {
        const auto stream = acceptTlsServer(sockets.first, cert.certPem(), cert.keyPem());
        VIGINE_EXPECT_TRUE(stream->ok());
        closeSocket(sockets.first);
    });
    const auto client = connectTlsClient(sockets.second, "localhost", cert.certPem());
    VIGINE_ASSERT_TRUE(client->ok());
    server.join();

    bool failed = false;
    for (int attempt = 0; attempt < 100 && !failed; ++attempt)
        failed = !client->writeAll(bytesOf("into a closed connection"));
    VIGINE_EXPECT_TRUE(failed);
    closeSocket(sockets.second);
}

// The farewell writes too: said to a peer that has closed, it does not end the process either.
VIGINE_TEST(Tls, AFarewellToAClosedConnectionDoesNotEndTheProcess)
{
    const SelfSignedCert cert = generateSelfSignedCert("localhost");
    const SocketPair sockets  = makeSocketPair();
    VIGINE_ASSERT_TRUE(sockets.connected);

    std::thread server([&] {
        const auto stream = acceptTlsServer(sockets.first, cert.certPem(), cert.keyPem());
        VIGINE_EXPECT_TRUE(stream->ok());
        closeSocket(sockets.first);
    });
    const auto client = connectTlsClient(sockets.second, "localhost", cert.certPem());
    VIGINE_ASSERT_TRUE(client->ok());
    server.join();

    client->shutdown();
    VIGINE_EXPECT_FALSE(client->writeAll(bytesOf("after the farewell")));
    closeSocket(sockets.second);
}

VIGINE_TEST(Tls, AFarewellOfARefusedStreamDoesNothing)
{
    const SelfSignedCert cert = generateSelfSignedCert("localhost");
    const SocketPair sockets  = makeSocketPair();
    VIGINE_ASSERT_TRUE(sockets.connected);

    const auto client = connectTlsClient(sockets.second, "", cert.certPem());
    client->shutdown();
    VIGINE_EXPECT_FALSE(client->ok());

    closeSocket(sockets.first);
    closeSocket(sockets.second);
}

VIGINE_TEST(Tls, ClientRejectsWrongHostname)
{
    const SelfSignedCert cert = generateSelfSignedCert("localhost");
    VIGINE_ASSERT_FALSE(cert.certPem().empty());

    const SocketPair sockets = makeSocketPair();
    VIGINE_ASSERT_TRUE(sockets.connected);

    std::thread server([&] {
        const auto stream = acceptTlsServer(sockets.first, cert.certPem(), cert.keyPem());
        (void)stream->ok(); // the client aborts on hostname mismatch
    });

    // The cert's SAN is "localhost"; a different expected hostname must fail
    // verification rather than silently accept the chain-valid certificate.
    const auto client = connectTlsClient(sockets.second,
                                                "wrong.example", cert.certPem());
    VIGINE_EXPECT_FALSE(client->ok());

    closeSocket(sockets.second); // EOF so the server's SSL_accept unblocks
    server.join();
    closeSocket(sockets.first);
}

VIGINE_TEST(Tls, ClientRejectsEmptyHostname)
{
    const SelfSignedCert cert = generateSelfSignedCert("localhost");
    VIGINE_ASSERT_FALSE(cert.certPem().empty());

    const SocketPair sockets = makeSocketPair();
    VIGINE_ASSERT_TRUE(sockets.connected);

    // An empty expected hostname is refused client-side before any handshake,
    // so no server is needed (starting one would just block on a peer that
    // never connects).
    const auto client = connectTlsClient(sockets.second, "", cert.certPem());
    VIGINE_EXPECT_FALSE(client->ok());
    VIGINE_EXPECT_EQ(client->failureReason(),
                     std::string{"no host name was given to check the certificate against"});

    closeSocket(sockets.first);
    closeSocket(sockets.second);
}

VIGINE_TEST(Tls, AServerThatRefusesBeforeTheHandshakeSaysWhy)
{
    const SelfSignedCert own     = generateSelfSignedCert("localhost");
    const SelfSignedCert another = generateSelfSignedCert("localhost");
    const SocketPair sockets     = makeSocketPair();
    VIGINE_ASSERT_TRUE(sockets.connected);

    const auto otherKey = acceptTlsServer(sockets.first, own.certPem(), another.keyPem());
    VIGINE_EXPECT_FALSE(otherKey->ok());
    VIGINE_EXPECT_EQ(otherKey->failureReason().find("the server's key could not be used"), 0U)
        << otherKey->failureReason();
    const auto noCertificate = acceptTlsServer(sockets.first, "no certificate", own.keyPem());
    VIGINE_EXPECT_FALSE(noCertificate->ok());
    VIGINE_EXPECT_EQ(
        noCertificate->failureReason().find("the server's certificate could not be used"), 0U)
        << noCertificate->failureReason();

    closeSocket(sockets.first);
    closeSocket(sockets.second);
}

VIGINE_TEST(Tls, AnEndWhoseOtherEndIsGoneSaysWhyAndTheProcessLives)
{
    const SelfSignedCert cert  = generateSelfSignedCert("localhost");
    const SocketPair forServer = makeSocketPair();
    const SocketPair forClient = makeSocketPair();
    VIGINE_ASSERT_TRUE(forServer.connected && forClient.connected);
    closeSocket(forServer.second); // gone before it says a word
    closeSocket(forClient.first);

    const auto server = acceptTlsServer(forServer.first, cert.certPem(), cert.keyPem());
    VIGINE_EXPECT_FALSE(server->ok());
    VIGINE_EXPECT_FALSE(server->failureReason().empty());
    const auto client = connectTlsClient(forClient.second, "localhost", cert.certPem());
    VIGINE_EXPECT_FALSE(client->ok());
    VIGINE_EXPECT_FALSE(client->failureReason().empty());

    closeSocket(forServer.first);
    closeSocket(forClient.second);
}

VIGINE_TEST(Tls, AServerThatHearsNoTlsSaysWhy)
{
    const SelfSignedCert cert = generateSelfSignedCert("localhost");
    const SocketPair sockets  = makeSocketPair();
    VIGINE_ASSERT_TRUE(sockets.connected);
    constexpr std::string_view kNoTls = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
#if defined(_WIN32)
    (void)::send(static_cast<SOCKET>(sockets.second), kNoTls.data(),
                 static_cast<int>(kNoTls.size()), 0);
#else
    (void)::send(static_cast<int>(sockets.second), kNoTls.data(), kNoTls.size(), 0);
#endif

    const auto server = acceptTlsServer(sockets.first, cert.certPem(), cert.keyPem());
    VIGINE_EXPECT_FALSE(server->ok());
    VIGINE_EXPECT_EQ(server->failureReason().find("TLS handshake failed: "), 0U)
        << server->failureReason();

    closeSocket(sockets.first);
    closeSocket(sockets.second);
}

namespace
{
struct Issued
{
    std::string certPem;
    std::string keyPem;
};

std::string pemOfCert(X509 *certificate)
{
    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, certificate);
    char *data      = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    std::string text(data, static_cast<std::size_t>(size));
    BIO_free(bio);
    return text;
}

std::string pemOfKey(EVP_PKEY *key)
{
    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr);
    char *data      = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    std::string text(data, static_cast<std::size_t>(size));
    BIO_free(bio);
    return text;
}

// Makes a certificate for `name`, signed by `issuer` (self-signed when issuer is null).
X509 *makeCert(EVP_PKEY *key, const char *name, X509 *issuer, EVP_PKEY *issuerKey, bool authority)
{
    X509 *certificate = X509_new();
    X509_set_version(certificate, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(certificate), authority ? 1 : 2);
    X509_gmtime_adj(X509_getm_notBefore(certificate), 0);
    X509_gmtime_adj(X509_getm_notAfter(certificate), 60L * 60 * 24);
    X509_set_pubkey(certificate, key);
    X509_NAME *subject = X509_get_subject_name(certificate);
    // MBSTRING_ASC is OpenSSL's own macro (MBSTRING_FLAG | 1): its value is fixed by OpenSSL.
    constexpr int kAsciiText = MBSTRING_ASC; // NOLINT(bugprone-signed-bitwise)
    X509_NAME_add_entry_by_txt(subject, "CN", kAsciiText,
                               reinterpret_cast<const unsigned char *>(name), -1, -1, 0);
    X509_set_issuer_name(certificate, issuer != nullptr ? X509_get_subject_name(issuer) : subject);

    X509V3_CTX context;
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, issuer != nullptr ? issuer : certificate, certificate, nullptr, nullptr,
                   0);
    const char *constraints = authority ? "critical,CA:TRUE" : "CA:FALSE";
    X509_EXTENSION *basic   = X509V3_EXT_conf_nid(nullptr, &context, NID_basic_constraints, constraints);
    X509_add_ext(certificate, basic, -1);
    X509_EXTENSION_free(basic);
    if (!authority)
    {
        const std::string san = std::string("DNS:") + name;
        X509_EXTENSION *alt =
            X509V3_EXT_conf_nid(nullptr, &context, NID_subject_alt_name, san.c_str());
        X509_add_ext(certificate, alt, -1);
        X509_EXTENSION_free(alt);
    }
    X509_sign(certificate, issuerKey != nullptr ? issuerKey : key, nullptr);
    return certificate;
}

EVP_PKEY *newKey()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
}

// A test root and a "localhost" leaf signed by it.
void issueChain(Issued &root, Issued &leaf)
{
    EVP_PKEY *rootKey  = newKey();
    X509 *rootCert     = makeCert(rootKey, "Vigine Test Root", nullptr, nullptr, true);
    EVP_PKEY *leafKey  = newKey();
    X509 *leafCert     = makeCert(leafKey, "localhost", rootCert, rootKey, false);
    root.certPem       = pemOfCert(rootCert);
    leaf.certPem       = pemOfCert(leafCert);
    leaf.keyPem        = pemOfKey(leafKey);
    X509_free(rootCert);
    X509_free(leafCert);
    EVP_PKEY_free(rootKey);
    EVP_PKEY_free(leafKey);
}

// One handshake against a local server holding `leaf`; the client trusts `rootsFile` (or the
// system roots when it is empty). Returns the client's stream state through the out-params.
void handshake(const Issued &leaf, const std::string &rootsFile, bool &ok, std::string &reason)
{
    // A refused client closes early; the server's alert would then raise SIGPIPE.
#if !defined(_WIN32)
    (void)std::signal(SIGPIPE, SIG_IGN);
#endif
    const SocketPair sockets = makeSocketPair();
    VIGINE_ASSERT_TRUE(sockets.connected);
    std::thread server([&] {
        const auto stream = acceptTlsServer(sockets.first, leaf.certPem, leaf.keyPem);
        (void)stream->ok();
    });
    const auto client = connectTlsClient(sockets.second, "localhost",
                                                {}, rootsFile);
    ok               = client->ok();
    reason           = client->failureReason();
    closeSocket(sockets.second);
    server.join();
    closeSocket(sockets.first);
}
} // namespace

VIGINE_TEST(Tls, ClientTrustsALeafOnlyThroughTheGivenRoot)
{
    Issued root;
    Issued leaf;
    issueChain(root, leaf);
    const std::string rootFile = (std::filesystem::temp_directory_path() / "vigine-test-root.pem").string();
    {
        std::ofstream out(rootFile);
        out << root.certPem;
    }

    bool ok = false;
    std::string reason;
    handshake(leaf, rootFile, ok, reason);
    VIGINE_EXPECT_TRUE(ok) << reason;

    // The system roots do not know the test root: the same server must now be refused,
    // with the verify reason.
    handshake(leaf, {}, ok, reason);
    VIGINE_EXPECT_FALSE(ok);
    VIGINE_EXPECT_NE(reason.find("certificate verification failed"), std::string::npos) << reason;
    (void)std::remove(rootFile.c_str());
}

VIGINE_TEST(Tls, MissingRootsFileFailsWithThatReason)
{
    Issued root;
    Issued leaf;
    issueChain(root, leaf);
    bool ok = true;
    std::string reason;
    handshake(leaf, "/nonexistent/vigine-roots.pem", ok, reason);
    VIGINE_EXPECT_FALSE(ok);
    VIGINE_EXPECT_NE(reason.find("trusted roots file"), std::string::npos) << reason;
}

VIGINE_TEST(Tls, SystemRootsLoadAtLeastOne)
{
    VIGINE_EXPECT_GT(tlsSystemRootCount(), 0U);
}
