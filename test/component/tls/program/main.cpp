// One end of a TLS connection on this machine by the public interface of the library, and its
// compare in constant time, one order a run, for the scenarios of test/component/tls. What a run
// got is said in lines of text.
#include "vigine/crypto/compare.h"
#include "vigine/crypto/tls.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <fstream>
#include <functional>
#include <ios>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace
{
using namespace vigine::crypto;

#if defined(_WIN32)
using Socket = SOCKET;
constexpr Socket kNoSocket = INVALID_SOCKET;
void closeSocket(Socket socket) { ::closesocket(socket); }
void startSockets()
{
    WSADATA data;
    if (::WSAStartup(MAKEWORD(2, 2), &data) != 0)
        throw std::runtime_error("no sockets");
}
#else
using Socket = int;
constexpr Socket kNoSocket = -1;
void closeSocket(Socket socket) { ::close(socket); }
void startSockets() {}
#endif

// This machine alone: the loopback address, and a port of the system's choice when none is named.
sockaddr_in localAddress(std::uint16_t port)
{
    sockaddr_in address{};
    address.sin_family      = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port        = htons(port);
    return address;
}

Socket opened()
{
    startSockets();
    const Socket socket = ::socket(AF_INET, SOCK_STREAM, 0);
    if (socket == kNoSocket)
        throw std::runtime_error("no socket could be opened");
    return socket;
}

Socket connectedTo(std::uint16_t port)
{
    const Socket socket       = opened();
    const sockaddr_in address = localAddress(port);
    if (::connect(socket, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0)
        throw std::runtime_error("nobody listens there");
    return socket;
}

// Says its port and gives the first connection to it.
Socket acceptedOne()
{
    const Socket listener = opened();
    sockaddr_in address   = localAddress(0);
    auto *place           = reinterpret_cast<sockaddr *>(&address);
#if defined(_WIN32)
    int size = sizeof(address);
#else
    socklen_t size = sizeof(address);
#endif
    if (::bind(listener, place, size) != 0 || ::listen(listener, 1) != 0 ||
        ::getsockname(listener, place, &size) != 0)
        throw std::runtime_error("no port to listen on");
    std::cout << "port " << ntohs(address.sin_port) << '\n' << std::flush;
    const Socket socket = ::accept(listener, nullptr, nullptr);
    closeSocket(listener);
    return socket;
}

std::string contentOf(const std::string &path)
{
    std::ifstream file{path, std::ios::binary};
    return {std::istreambuf_iterator<char>{file}, std::istreambuf_iterator<char>{}};
}

int certificate(const std::vector<std::string> &words)
{
    const SelfSignedCert made = generateSelfSignedCert(words.at(2));
    std::ofstream{words.at(3), std::ios::binary} << made.certPem();
    std::ofstream{words.at(4), std::ios::binary} << made.keyPem();
    return 0;
}

int shaken(const ITlsStream &stream)
{
    std::cout << (stream.ok() ? "connected" : "refused: " + stream.failureReason()) << '\n'
              << std::flush;
    return stream.ok() ? 0 : 1;
}

// The far end has closed: the run waits for the word that it has, and writes until a write fails.
void writeToNobody(ITlsStream &stream)
{
    std::string word;
    std::getline(std::cin, word);
    const std::string text(1000, 'a');
    int written = 0;
    while (written < 100 && stream.writeAll(std::as_bytes(std::span{text})))
        ++written;
    std::cout << (written < 100 ? "a write failed" : "every write went well") << '\n' << std::flush;
}

// The far end has closed, and the first write learns it only after it is made; then the farewell is
// said.
void farewellToNobody(ITlsStream &stream)
{
    std::string word;
    std::getline(std::cin, word);
    (void)stream.writeAll(std::as_bytes(std::span{word}));
    std::this_thread::sleep_for(std::chrono::milliseconds{500});
    stream.shutdown();
    std::cout << "said farewell" << '\n' << std::flush;
}

int client(const std::vector<std::string> &words)
{
    const Socket socket      = connectedTo(static_cast<std::uint16_t>(std::stoul(words.at(2))));
    const std::string &trust = words.at(4);
    const std::string &file  = words.at(5);
    const std::string host   = words.at(3) == "nobody" ? std::string{} : words.at(3);
    const auto stream =
        connectTlsClient(socket, host, trust == "certificate" ? contentOf(file) : std::string{},
                         trust == "roots" ? file : std::string{});
    if (shaken(*stream) != 0)
    {
        closeSocket(socket);
        return 0;
    }
    if (words.at(6) == "write" || words.at(6) == "farewell")
    {
        words.at(6) == "write" ? writeToNobody(*stream) : farewellToNobody(*stream);
        closeSocket(socket);
        return 0;
    }
    const std::string text = contentOf(words.at(6));
    std::string back(text.size(), '\0');
    const bool sent = stream->writeAll(std::as_bytes(std::span{text}));
    const bool read = sent && stream->readExact(std::as_writable_bytes(std::span{back}));
    std::cout << (read && back == text ? "its text came back" : "its text did not come back")
              << '\n'
              << std::flush;
    stream->shutdown();
    closeSocket(socket);
    return 0;
}

// Gives back what it reads, so many bytes in all.
int server(const std::vector<std::string> &words)
{
    const Socket socket = acceptedOne();
    const auto stream   = acceptTlsServer(socket, contentOf(words.at(2)), contentOf(words.at(3)));
    std::string text(std::stoul(words.at(4)), '\0');
    if (shaken(*stream) == 0 && !text.empty())
    {
        const bool read = stream->readExact(std::as_writable_bytes(std::span{text}));
        const bool sent = read && stream->writeAll(std::as_bytes(std::span{text}));
        std::cout << (sent ? "gave the text back" : "got no text") << '\n' << std::flush;
        stream->shutdown();
    }
    closeSocket(socket);
    return 0;
}

int roots(const std::vector<std::string> & /*words*/)
{
    std::cout << tlsSystemRootCount() << '\n';
    return 0;
}

int equal(const std::vector<std::string> &words)
{
    const std::string left = contentOf(words.at(2)), right = contentOf(words.at(3));
    std::cout << (equalConstantTime(std::as_bytes(std::span{left}), std::as_bytes(std::span{right}))
                      ? "equal"
                      : "different")
              << '\n';
    return 0;
}

// The median time, in nanoseconds, of the compare of blocks that differ in the first byte, in the
// last and nowhere.
int times(const std::vector<std::string> & /*words*/)
{
    constexpr std::size_t kSize = 1U << 20U, kRounds = 201;
    const std::vector<std::byte> one(kSize, std::byte{7});
    std::array<std::vector<std::byte>, 3> others{one, one, one};
    others[0].front() = std::byte{8};
    others[1].back()  = std::byte{8};
    std::array<std::vector<long long>, 3> taken;
    int equals = 0;
    for (std::size_t round = 0; round < kRounds; ++round)
        for (std::size_t which = 0; which < others.size(); ++which)
        {
            const auto from  = std::chrono::steady_clock::now();
            equals          += equalConstantTime(one, others[which]) ? 1 : 0;
            taken[which].push_back((std::chrono::steady_clock::now() - from).count());
        }
    for (std::vector<long long> &each : taken)
    {
        std::ranges::nth_element(each, each.begin() + kRounds / 2);
        std::cout << each[kRounds / 2] << ' ';
    }
    std::cout << equals << '\n';
    return 0;
}

int run(const std::vector<std::string> &words)
{
    const std::map<std::string, std::function<int(const std::vector<std::string> &)>> orders{
        {"certificate", certificate},
        {"client",      client     },
        {"server",      server     },
        {"roots",       roots      },
        {"equal",       equal      },
        {"times",       times      }
    };
    const auto order = words.size() > 1 ? orders.find(words[1]) : orders.end();
    if (order != orders.end())
        return order->second(words);
    std::cerr << "usage: viginecrypto_tls certificate <host> <certificate> <key> | server "
                 "<certificate> <key> <bytes> |\n"
                 "client <port> <host> certificate|roots|system <file> <text file>|write|farewell "
                 "| roots | equal <file> <file> | times\n";
    return 2;
}
} // namespace

int main(int argc, char **argv)
{
    try
    {
        return run({argv, argv + argc});
    } catch (const std::exception &error)
    {
        std::cerr << "ended by: " << error.what() << '\n';
        return 3;
    }
}
