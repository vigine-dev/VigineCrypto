// One operation of the library a run, on bytes named in hexadecimal; what it gave is said in lines
// of hexadecimal, for the scenarios of test/component/values, which compare it with what the
// standards publish. The word "-" stands for no bytes, and the answer "nothing" for a refusal of
// the library.
#include "vigine/crypto/aesgcm.h"
#include "vigine/crypto/ed25519.h"
#include "vigine/crypto/hash.h"
#include "vigine/crypto/hkdf.h"
#include "vigine/crypto/mlkem.h"
#include "vigine/crypto/random.h"
#include "vigine/crypto/spake2.h"
#include "vigine/crypto/x25519.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace
{
using namespace vigine::crypto;
using Words = std::vector<std::string>;
using Bytes = std::vector<std::byte>;

Bytes bytesOf(const std::string &hex)
{
    Bytes bytes;
    if (hex == "-")
        return bytes;
    for (std::size_t index = 0; index + 1 < hex.size(); index += 2)
        bytes.push_back(static_cast<std::byte>(std::stoi(hex.substr(index, 2), nullptr, 16)));
    return bytes;
}

template <std::size_t Size>
std::array<std::byte, Size> exactly(const std::string &hex)
{
    const Bytes bytes = bytesOf(hex);
    if (bytes.size() != Size)
        throw std::invalid_argument(std::to_string(bytes.size()) + " bytes were given and " +
                                    std::to_string(Size) + " are taken");
    std::array<std::byte, Size> exact{};
    std::ranges::copy(bytes, exact.begin());
    return exact;
}

std::string hexOf(std::span<const std::byte> bytes)
{
    constexpr std::string_view kDigits = "0123456789abcdef";
    std::string hex;
    for (const std::byte byte : bytes)
    {
        hex += kDigits[std::to_integer<std::size_t>(byte >> 4U)];
        hex += kDigits[std::to_integer<std::size_t>(byte & std::byte{15})];
    }
    return hex.empty() ? "-" : hex;
}

void say(std::string_view what, std::span<const std::byte> bytes)
{
    std::cout << what << ' ' << hexOf(bytes) << '\n';
}

void sayNothing(std::string_view what) { std::cout << what << " nothing\n"; }

int signs(const Words &words)
{
    const Ed25519KeyPair pair = keyPairFromSeed(exactly<kEd25519SeedSize>(words.at(2)));
    say("public", pair.publicKey().bytes());
    say("signature", sign(pair.secretKey(), bytesOf(words.at(3))));
    return 0;
}

int verifies(const Words &words)
{
    const Ed25519PublicKey key{exactly<kEd25519PublicKeySize>(words.at(2))};
    const bool holds =
        verify(key, bytesOf(words.at(3)), exactly<kEd25519SignatureSize>(words.at(4)));
    std::cout << "signature " << (holds ? "holds" : "refused") << '\n';
    return 0;
}

int agrees(const Words &words)
{
    const X25519KeyPair own = x25519KeyPairFromScalar(exactly<kX25519PrivateKeySize>(words.at(2)));
    say("public", own.publicKey().bytes());
    const auto secret = x25519SharedSecret(
        own.secretKey(), X25519PublicKey{exactly<kX25519PublicKeySize>(words.at(3))});
    if (secret)
        say("secret", *secret);
    else
        sayNothing("secret");
    return 0;
}

int derives(const Words &words)
{
    const Bytes key = hkdfSha256(bytesOf(words.at(2)), bytesOf(words.at(3)), bytesOf(words.at(4)),
                                 std::stoul(words.at(5)));
    if (key.empty())
        sayNothing("key");
    else
        say("key", key);
    return 0;
}

int seals(const Words &words)
{
    const AesGcmSealed sealed =
        seal(AesGcmKey{exactly<kAesGcmKeySize>(words.at(2))},
             exactly<kAesGcmNonceSize>(words.at(3)), bytesOf(words.at(4)), bytesOf(words.at(5)));
    say("ciphertext", sealed.ciphertext());
    say("tag", sealed.tag());
    return 0;
}

int opens(const Words &words)
{
    const auto plain = open(AesGcmKey{exactly<kAesGcmKeySize>(words.at(2))},
                            exactly<kAesGcmNonceSize>(words.at(3)), bytesOf(words.at(4)),
                            exactly<kAesGcmTagSize>(words.at(6)), bytesOf(words.at(5)));
    if (plain)
        say("plaintext", *plain);
    else
        sayNothing("plaintext");
    return 0;
}

// The input of the published BLAKE3 vectors: so many bytes, counted from 0 to 250 and again from 0.
int hashes(const Words &words)
{
    Bytes input(std::stoul(words.at(2)));
    for (std::size_t index = 0; index < input.size(); ++index)
        input[index] = static_cast<std::byte>(index % 251);
    say("hash", blake3(input));
    return 0;
}

int password(const Words &words)
{
    say("password", spake2PasswordScalar(words.at(2), words.at(3)));
    return 0;
}

// One side of a pairing: its role, the password, the names of A and of B, its scalar, and the share
// of the other side when it is there already.
int pairs(const Words &words)
{
    const Spake2Role role = words.at(2) == "A" ? Spake2Role::A : Spake2Role::B;
    const auto side =
        beginSpake2WithScalar(role, bytesOf(words.at(3)), bytesOf(words.at(4)),
                              bytesOf(words.at(5)), exactly<kSpake2ScalarSize>(words.at(6)));
    if (!side)
    {
        sayNothing("share");
        return 0;
    }
    say("share", (*side)->share());
    if (words.size() < 8)
        return 0;
    const std::optional<Spake2Outcome> outcome = (*side)->finish(bytesOf(words.at(7)));
    if (!outcome)
    {
        sayNothing("key");
        return 0;
    }
    say("key", outcome->sharedKey());
    say("confirmation-a", outcome->confirmationA());
    say("confirmation-b", outcome->confirmationB());
    return 0;
}

// A secret for a fresh ML-KEM key, opened again with one byte of what was sent changed (or none,
// "-").
int encapsulates(const Words &words)
{
    const MlKemKeyPair pair = generateMlKemKeyPair();
    const auto made         = mlKemEncapsulate(pair.publicKey());
    if (!made)
        throw std::runtime_error("a key of the library's own was refused");
    std::array<std::byte, kMlKem768CiphertextSize> sent = made->ciphertext();
    if (words.at(2) != "-")
        sent.at(std::stoul(words.at(2))) ^= std::byte{1};
    const auto opened = mlKemDecapsulate(pair.secretKey(), sent);
    say("sent", made->sharedSecret());
    if (opened)
        say("opened", *opened);
    else
        sayNothing("opened");
    return 0;
}

// A secret for the holder of a key that came from the other end, every byte of it the same.
int encapsulatesFor(const Words &words)
{
    std::array<std::byte, kMlKem768PublicKeySize> key{};
    key.fill(bytesOf(words.at(2)).at(0));
    const auto made = mlKemEncapsulate(MlKemPublicKey{key});
    if (made)
        say("ciphertext", made->ciphertext());
    else
        sayNothing("ciphertext");
    return 0;
}

int draws(const Words &words)
{
    for (std::size_t left = std::stoul(words.at(2)); left > 0; --left)
    {
        Bytes buffer(std::stoul(words.at(3)));
        randomBytes(buffer);
        say("draw", buffer);
    }
    return 0;
}

int run(const Words &words)
{
    const std::map<std::string, std::function<int(const Words &)>> orders{
        {"sign",            signs          },
        {"verify",          verifies       },
        {"agree",           agrees         },
        {"derive",          derives        },
        {"seal",            seals          },
        {"open",            opens          },
        {"hash",            hashes         },
        {"password",        password       },
        {"pair",            pairs          },
        {"encapsulate",     encapsulates   },
        {"encapsulate-for", encapsulatesFor},
        {"draw",            draws          }
    };
    const auto order = words.size() > 2 ? orders.find(words[1]) : orders.end();
    if (order != orders.end())
        return order->second(words);
    std::cerr << "usage: viginecrypto_values <order> <words of the order>; the orders:";
    for (const auto &[name, action] : orders)
        std::cerr << ' ' << name;
    std::cerr << '\n';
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
