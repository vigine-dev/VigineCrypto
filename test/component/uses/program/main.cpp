// The crypto library as the engine uses it (its ICrypto, the secret store, the module state vault,
// the bus bridge): one command per use, each printing one JSON line the component scenarios of
// test/component/uses read.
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
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
using namespace vigine::crypto;

std::vector<std::byte> bytesOf(std::string_view text)
{
    std::vector<std::byte> out(text.size());
    std::ranges::transform(text, out.begin(),
                           [](char letter) { return static_cast<std::byte>(letter); });
    return out;
}

template <typename Bytes>
bool same(const Bytes &left, const Bytes &right)
{
    return std::ranges::equal(left, right);
}

const char *said(bool value) { return value ? "true" : "false"; }

int signs()
{
    const Ed25519KeyPair pair            = generateKeyPair();
    const std::vector<std::byte> message = bytesOf("the audit line");
    const auto signature                 = sign(pair.secretKey(), message);
    const bool verified                  = verify(pair.publicKey(), message, signature);
    const bool otherRefused = !verify(pair.publicKey(), bytesOf("another line"), signature);
    std::array<std::byte, kEd25519SeedSize> seed{};
    pair.secretKey().withBytes([&](std::span<const std::byte, kEd25519SeedSize> bytes) {
        std::ranges::copy(bytes, seed.begin());
    });
    const Ed25519KeyPair restored = keyPairFromSeed(seed);
    const bool sameKey            = same(restored.publicKey().bytes(), pair.publicKey().bytes());
    const bool restoredSigns =
        verify(pair.publicKey(), message, sign(restored.secretKey(), message));
    std::printf("{\"verified\":%s,\"other_refused\":%s,\"restored_same_key\":%s,\"restored_signs\":"
                "%s,\"signature_size\":%zu}\n",
                said(verified), said(otherRefused), said(sameKey), said(restoredSigns),
                signature.size());
    return 0;
}

int hashes()
{
    const std::vector<std::byte> whole = bytesOf("one record, then the next");
    const auto once                    = blake3(whole);
    std::unique_ptr<IHasher> hasher    = createBlake3Hasher();
    hasher->update(std::span(whole).first(11));
    hasher->update(std::span(whole).subspan(11));
    const bool sameStreamed = same(once, hasher->finalize());
    const bool otherDiffers = !same(once, blake3(bytesOf("another record")));
    std::printf("{\"size\":%zu,\"streamed_same\":%s,\"other_differs\":%s}\n", once.size(),
                said(sameStreamed), said(otherDiffers));
    return 0;
}

int derives()
{
    const std::vector<std::byte> secret = bytesOf("shared secret"), salt = bytesOf("salt");
    const std::vector<std::byte> first = hkdfSha256(secret, salt, bytesOf("tunnel"), 42);
    const std::vector<std::byte> again = hkdfSha256(secret, salt, bytesOf("tunnel"), 42);
    const std::vector<std::byte> other = hkdfSha256(secret, salt, bytesOf("envelope"), 42);
    std::printf("{\"size\":%zu,\"repeatable\":%s,\"info_parts\":%s}\n", first.size(),
                said(same(first, again)), said(!same(first, other)));
    return 0;
}

bool cipherRoundTrip(const AesGcmKey &key)
{
    bool opened = false;
    key.withBytes([&](std::span<const std::byte, kAesGcmKeySize> bytes) {
        std::unique_ptr<IAesGcmCipher> cipher = createAesGcmCipher(bytes);
        const std::array<std::byte, kAesGcmNonceSize> nonce{};
        std::vector<std::byte> frame       = bytesOf("one frame of the tunnel");
        const std::vector<std::byte> plain = frame;
        std::array<std::byte, kAesGcmTagSize> tag{};
        cipher->seal(nonce, frame, {}, frame, tag);
        opened = cipher->open(nonce, frame, tag, {}, frame) && same(frame, plain);
    });
    return opened;
}

// AesGcmKey::random draws from the library's CSPRNG (randomBytes), not from libc's random(): the
// analyzer matches the name only
AesGcmKey freshKey()
{
    return AesGcmKey::random(); // NOLINT(clang-analyzer-security.insecureAPI.rand)
}

int seals()
{
    const AesGcmKey key = freshKey();
    const std::array<std::byte, kAesGcmNonceSize> nonce{std::byte{1}};
    const std::vector<std::byte> plain = bytesOf("the stored secret");
    const AesGcmSealed sealed          = seal(key, nonce, plain, bytesOf("its name"));
    const std::optional<std::vector<std::byte>> opened =
        open(key, nonce, sealed.ciphertext(), sealed.tag(), bytesOf("its name"));
    std::array<std::byte, kAesGcmTagSize> wrongTag  = sealed.tag();
    wrongTag[0]                                    ^= std::byte{1};
    const bool tamperRefused =
        !open(key, nonce, sealed.ciphertext(), wrongTag, bytesOf("its name")).has_value();
    const bool otherAadRefused =
        !open(key, nonce, sealed.ciphertext(), sealed.tag(), bytesOf("another name")).has_value();
    std::printf("{\"opened\":%s,\"tamper_refused\":%s,\"other_aad_refused\":%s,\"cipher_round_"
                "trip\":%s,\"tag_size\":%zu}\n",
                said(opened.has_value() && same(*opened, plain)), said(tamperRefused),
                said(otherAadRefused), said(cipherRoundTrip(key)), sealed.tag().size());
    return 0;
}

int agrees()
{
    const X25519KeyPair own = generateX25519KeyPair(), participant = generateX25519KeyPair();
    const auto mine   = x25519SharedSecret(own.secretKey(), participant.publicKey());
    const auto theirs = x25519SharedSecret(participant.secretKey(), own.publicKey());
    std::array<std::byte, kX25519PrivateKeySize> scalar{};
    own.secretKey().withBytes([&](std::span<const std::byte, kX25519PrivateKeySize> bytes) {
        std::ranges::copy(bytes, scalar.begin());
    });
    const X25519KeyPair restored = x25519KeyPairFromScalar(scalar);
    std::printf("{\"agreed\":%s,\"restored_same_key\":%s}\n",
                said(mine && theirs && same(*mine, *theirs)),
                said(same(restored.publicKey().bytes(), own.publicKey().bytes())));
    return 0;
}

int encapsulates()
{
    const MlKemKeyPair pair = generateMlKemKeyPair();
    const std::optional<MlKemEncapsulation> made =
        mlKemEncapsulate(MlKemPublicKey{pair.publicKey().bytes()});
    const auto shared =
        made ? mlKemDecapsulate(pair.secretKey(), made->ciphertext()) : std::nullopt;
    std::printf("{\"shared\":%s,\"public_size\":%zu,\"ciphertext_size\":%zu}\n",
                said(made && shared && same(*shared, made->sharedSecret())),
                pair.publicKey().bytes().size(), made ? made->ciphertext().size() : std::size_t{0});
    return 0;
}

std::optional<Spake2Outcome> exchange(std::string_view codeA, std::string_view codeB,
                                      Spake2Outcome *outcomeA)
{
    const auto passwordA             = spake2PasswordScalar("pairing", codeA),
               passwordB             = spake2PasswordScalar("pairing", codeB);
    const std::vector<std::byte> idA = bytesOf("machine A"), idB = bytesOf("machine B");
    auto sideA = beginSpake2(Spake2Role::A, passwordA, idA, idB);
    auto sideB = beginSpake2(Spake2Role::B, passwordB, idA, idB);
    if (!sideA || !sideB)
        return std::nullopt;
    std::optional<Spake2Outcome> fromA = (*sideA)->finish((*sideB)->share());
    std::optional<Spake2Outcome> fromB = (*sideB)->finish((*sideA)->share());
    if (!fromA || !fromB)
        return std::nullopt;
    *outcomeA = std::move(*fromA);
    return fromB;
}

int pairs()
{
    const std::array<std::byte, kSpake2KeySize> none{};
    const std::array<std::byte, kSpake2ConfirmationSize> noConfirmation{};
    Spake2Outcome sameA{none, noConfirmation, noConfirmation},
        otherA{none, noConfirmation, noConfirmation};
    const std::optional<Spake2Outcome> sameB  = exchange("482913", "482913", &sameA);
    const std::optional<Spake2Outcome> otherB = exchange("482913", "000001", &otherA);
    const bool agreed  = sameB && same(sameA.sharedKey(), sameB->sharedKey()) &&
                         same(sameA.confirmationB(), sameB->confirmationB());
    const bool differs = !otherB || !same(otherA.sharedKey(), otherB->sharedKey());
    std::printf("{\"same_code_agrees\":%s,\"other_code_differs\":%s}\n", said(agreed),
                said(differs));
    return 0;
}

int draws()
{
    std::array<std::byte, 32> first{}, second{};
    randomBytes(first);
    randomBytes(second);
    std::printf("{\"differ\":%s}\n", said(!same(first, second)));
    return 0;
}

int run(int argc, char **argv)
{
    const std::map<std::string, std::function<int()>> commands{
        {"sign",        signs       },
        {"hash",        hashes      },
        {"derive",      derives     },
        {"seal",        seals       },
        {"agree",       agrees      },
        {"encapsulate", encapsulates},
        {"pair",        pairs       },
        {"random",      draws       }
    };
    const auto found = argc == 2 ? commands.find(argv[1]) : commands.end();
    if (found == commands.end())
    {
        std::printf("{\"refused\":\"one command of: sign hash derive seal agree encapsulate pair "
                    "random\"}\n");
        return 2;
    }
    return found->second();
}
} // namespace

int main(int argc, char **argv)
{
    try
    {
        return run(argc, argv);
    } catch (...)
    {
        std::printf("{\"refused\":\"the command threw\"}\n");
        return 3;
    }
}
