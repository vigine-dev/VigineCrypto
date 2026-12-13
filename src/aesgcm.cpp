#include "cryptodetail.h"

#include "vigine/crypto/aesgcm.h"
#include "vigine/crypto/random.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <functional>
#include <limits>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace vigine::crypto
{

IAesGcmCipher::~IAesGcmCipher() = default;

using detail::CipherCtxPtr;
using detail::fatal;

namespace
{

// OpenSSL takes every length as int; a larger buffer would arrive as a negative count.
bool fitsOpenSslLength(std::size_t size)
{
    return size <= static_cast<std::size_t>(std::numeric_limits<int>::max());
}

} // namespace

AesGcmKey::AesGcmKey(std::span<const std::byte, kAesGcmKeySize> bytes)
{
    std::copy(bytes.begin(), bytes.end(), _bytes.begin());
}

AesGcmKey AesGcmKey::random()
{
    std::array<std::byte, kAesGcmKeySize> bytes{};
    randomBytes(bytes);
    AesGcmKey key{std::span<const std::byte, kAesGcmKeySize>{bytes}};
    OPENSSL_cleanse(bytes.data(), bytes.size());
    return key;
}

AesGcmKey::AesGcmKey(AesGcmKey &&other) noexcept
{
    _bytes = other._bytes;
    OPENSSL_cleanse(other._bytes.data(), other._bytes.size());
}

AesGcmKey &AesGcmKey::operator=(AesGcmKey &&other) noexcept
{
    if (this != &other)
    {
        OPENSSL_cleanse(_bytes.data(), _bytes.size());
        _bytes = other._bytes;
        OPENSSL_cleanse(other._bytes.data(), other._bytes.size());
    }
    return *this;
}

AesGcmKey::~AesGcmKey() { OPENSSL_cleanse(_bytes.data(), _bytes.size()); }

void AesGcmKey::withBytes(
    const std::function<void(std::span<const std::byte, kAesGcmKeySize>)> &reader) const
{
    reader(std::span<const std::byte, kAesGcmKeySize>{_bytes});
}

AesGcmSealed seal(const AesGcmKey &key, std::span<const std::byte, kAesGcmNonceSize> nonce,
                  std::span<const std::byte> plaintext, std::span<const std::byte> aad)
{
    if (!fitsOpenSslLength(plaintext.size()) || !fitsOpenSslLength(aad.size()))
        fatal("crypto.aesgcm.seal_size");

    std::vector<std::byte> ciphertext(plaintext.size());
    std::array<std::byte, kAesGcmTagSize> tag{};

    key.withBytes([&](std::span<const std::byte, kAesGcmKeySize> keyBytes) {
        CipherCtxPtr ctx{EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free};
        if (!ctx ||
            EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(kAesGcmNonceSize), nullptr) != 1 ||
            EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr,
                               reinterpret_cast<const unsigned char *>(keyBytes.data()),
                               reinterpret_cast<const unsigned char *>(nonce.data())) != 1)
            fatal("crypto.aesgcm.seal_init");

        // The AAD update reports its own byte count, which must NOT feed the
        // ciphertext output offset (that comes only from the plaintext update);
        // otherwise an AAD-only seal would index past the ciphertext buffer.
        int aadProcessed = 0;
        if (!aad.empty() && EVP_EncryptUpdate(ctx.get(), nullptr, &aadProcessed,
                                              reinterpret_cast<const unsigned char *>(aad.data()),
                                              static_cast<int>(aad.size())) != 1)
            fatal("crypto.aesgcm.seal_aad");

        int processed = 0;
        if (!plaintext.empty() &&
            EVP_EncryptUpdate(ctx.get(),
                              reinterpret_cast<unsigned char *>(ciphertext.data()),
                              &processed, reinterpret_cast<const unsigned char *>(plaintext.data()),
                              static_cast<int>(plaintext.size())) != 1)
            fatal("crypto.aesgcm.seal_update");

        int finalLen = 0;
        if (EVP_EncryptFinal_ex(
                ctx.get(), reinterpret_cast<unsigned char *>(ciphertext.data()) + processed,
                &finalLen) != 1)
            fatal("crypto.aesgcm.seal_final");

        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kAesGcmTagSize),
                                reinterpret_cast<unsigned char *>(tag.data())) != 1)
            fatal("crypto.aesgcm.seal_tag");
    });

    return AesGcmSealed{std::move(ciphertext), tag};
}

std::optional<std::vector<std::byte>> open(const AesGcmKey &key,
                                           std::span<const std::byte, kAesGcmNonceSize> nonce,
                                           std::span<const std::byte> ciphertext,
                                           std::span<const std::byte, kAesGcmTagSize> tag,
                                           std::span<const std::byte> aad)
{
    // Refused like a failed tag: nothing is decrypted or allocated.
    if (!fitsOpenSslLength(ciphertext.size()) || !fitsOpenSslLength(aad.size()))
        return std::nullopt;

    std::vector<std::byte> plaintext(ciphertext.size());
    bool authentic = false;

    key.withBytes([&](std::span<const std::byte, kAesGcmKeySize> keyBytes) {
        CipherCtxPtr ctx{EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free};
        if (!ctx ||
            EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(kAesGcmNonceSize), nullptr) != 1 ||
            EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr,
                               reinterpret_cast<const unsigned char *>(keyBytes.data()),
                               reinterpret_cast<const unsigned char *>(nonce.data())) != 1)
            fatal("crypto.aesgcm.open_init");

        // Separate counter for AAD so it never feeds the plaintext output
        // offset (see seal): an AAD-only open must not index past the buffer.
        int aadProcessed = 0;
        if (!aad.empty() && EVP_DecryptUpdate(ctx.get(), nullptr, &aadProcessed,
                                              reinterpret_cast<const unsigned char *>(aad.data()),
                                              static_cast<int>(aad.size())) != 1)
            fatal("crypto.aesgcm.open_aad");

        int processed = 0;
        if (!ciphertext.empty() &&
            EVP_DecryptUpdate(ctx.get(), reinterpret_cast<unsigned char *>(plaintext.data()),
                              &processed,
                              reinterpret_cast<const unsigned char *>(ciphertext.data()),
                              static_cast<int>(ciphertext.size())) != 1)
            fatal("crypto.aesgcm.open_update");

        // A non-const copy is required: the control call takes a void* tag.
        std::array<std::byte, kAesGcmTagSize> tagCopy{};
        std::copy(tag.begin(), tag.end(), tagCopy.begin());
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(kAesGcmTagSize),
                                tagCopy.data()) != 1)
            fatal("crypto.aesgcm.open_set_tag");

        int finalLen = 0;
        // DecryptFinal returns > 0 only when the tag verifies; a failure here
        // is the legitimate "tampered or wrong key" answer, not a fatal error.
        authentic = EVP_DecryptFinal_ex(
                        ctx.get(), reinterpret_cast<unsigned char *>(plaintext.data()) + processed,
                        &finalLen) > 0;
    });

    if (!authentic)
    {
        // GCM is online: DecryptUpdate already wrote decrypted bytes before the
        // tag check failed. Never expose unauthenticated plaintext -- wipe it.
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        return std::nullopt;
    }
    return plaintext;
}

namespace
{

// The key goes into the context once; every message after sets its nonce alone.
void keyContext(EVP_CIPHER_CTX *context, bool sealing,
                std::span<const std::byte, kAesGcmKeySize> key)
{
    const auto init = sealing ? &EVP_EncryptInit_ex : &EVP_DecryptInit_ex;
    if (context == nullptr || init(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kAesGcmNonceSize),
                            nullptr) != 1 ||
        init(context, nullptr, nullptr, reinterpret_cast<const unsigned char *>(key.data()),
             nullptr) != 1)
        fatal("crypto.aesgcm.cipher_init");
}

const unsigned char *bytesOf(std::span<const std::byte> bytes)
{
    return reinterpret_cast<const unsigned char *>(bytes.data());
}

unsigned char *writableBytesOf(std::span<std::byte> bytes)
{
    return reinterpret_cast<unsigned char *>(bytes.data());
}

class AesGcmCipher final : public IAesGcmCipher
{
  public:
    explicit AesGcmCipher(std::span<const std::byte, kAesGcmKeySize> key)
    {
        keyContext(_contexts.sealing.get(), true, key);
        keyContext(_contexts.opening.get(), false, key);
    }

    void seal(std::span<const std::byte, kAesGcmNonceSize> nonce,
              std::span<const std::byte> plaintext, std::span<const std::byte> aad,
              std::span<std::byte> out, std::span<std::byte, kAesGcmTagSize> tag) override;
    bool open(std::span<const std::byte, kAesGcmNonceSize> nonce,
              std::span<const std::byte> ciphertext,
              std::span<const std::byte, kAesGcmTagSize> tag, std::span<const std::byte> aad,
              std::span<std::byte> out) override;

  private:
    struct Contexts
    {
        CipherCtxPtr sealing{EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free};
        CipherCtxPtr opening{EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free};
    };
    Contexts _contexts;
};

void AesGcmCipher::seal(std::span<const std::byte, kAesGcmNonceSize> nonce,
                        std::span<const std::byte> plaintext, std::span<const std::byte> aad,
                        std::span<std::byte> out, std::span<std::byte, kAesGcmTagSize> tag)
{
    if (!fitsOpenSslLength(plaintext.size()) || !fitsOpenSslLength(aad.size()))
        fatal("crypto.aesgcm.cipher_seal_size");
    EVP_CIPHER_CTX *context = _contexts.sealing.get();
    if (out.size() != plaintext.size() ||
        EVP_EncryptInit_ex(context, nullptr, nullptr, nullptr, bytesOf(nonce)) != 1)
        fatal("crypto.aesgcm.cipher_seal_nonce");
    int counted = 0;
    if (!aad.empty() && EVP_EncryptUpdate(context, nullptr, &counted, bytesOf(aad),
                                          static_cast<int>(aad.size())) != 1)
        fatal("crypto.aesgcm.cipher_seal_aad");
    int processed = 0;
    if (!plaintext.empty() &&
        EVP_EncryptUpdate(context, writableBytesOf(out), &processed, bytesOf(plaintext),
                          static_cast<int>(plaintext.size())) != 1)
        fatal("crypto.aesgcm.cipher_seal_update");
    int finalLength = 0;
    if (EVP_EncryptFinal_ex(context, writableBytesOf(out) + processed, &finalLength) != 1 ||
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_GET_TAG, static_cast<int>(kAesGcmTagSize),
                            writableBytesOf(tag)) != 1)
        fatal("crypto.aesgcm.cipher_seal_final");
}

bool AesGcmCipher::open(std::span<const std::byte, kAesGcmNonceSize> nonce,
                        std::span<const std::byte> ciphertext,
                        std::span<const std::byte, kAesGcmTagSize> tag,
                        std::span<const std::byte> aad, std::span<std::byte> out)
{
    if (!fitsOpenSslLength(ciphertext.size()) || !fitsOpenSslLength(aad.size()))
        return false;
    EVP_CIPHER_CTX *context = _contexts.opening.get();
    if (out.size() != ciphertext.size() ||
        EVP_DecryptInit_ex(context, nullptr, nullptr, nullptr, bytesOf(nonce)) != 1)
        fatal("crypto.aesgcm.cipher_open_nonce");
    int counted = 0;
    if (!aad.empty() && EVP_DecryptUpdate(context, nullptr, &counted, bytesOf(aad),
                                          static_cast<int>(aad.size())) != 1)
        fatal("crypto.aesgcm.cipher_open_aad");
    int processed = 0;
    if (!ciphertext.empty() &&
        EVP_DecryptUpdate(context, writableBytesOf(out), &processed, bytesOf(ciphertext),
                          static_cast<int>(ciphertext.size())) != 1)
        fatal("crypto.aesgcm.cipher_open_update");
    std::array<std::byte, kAesGcmTagSize> expected{};
    std::copy(tag.begin(), tag.end(), expected.begin());
    int finalLength = 0;
    const bool authentic =
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kAesGcmTagSize),
                            expected.data()) == 1 &&
        EVP_DecryptFinal_ex(context, writableBytesOf(out) + processed, &finalLength) == 1;
    if (!authentic)
        OPENSSL_cleanse(out.data(), out.size());
    return authentic;
}

} // namespace

std::unique_ptr<IAesGcmCipher> createAesGcmCipher(std::span<const std::byte, kAesGcmKeySize> key)
{
    return std::make_unique<AesGcmCipher>(key);
}

} // namespace vigine::crypto
