#pragma once

#include <cstddef>
#include <span>
#include "vigine/crypto/viginecrypto_export.h"

namespace vigine::crypto
{

// Fills the buffer with cryptographically secure random bytes. There is no
// weaker fallback and no seeding knob -- a single vetted backend is used,
// and a failure (which it does not produce under normal operation) is fatal.
// Before the first draw the backend is checked once to be seeded and drawable.
VIGINECRYPTO_API void randomBytes(std::span<std::byte> out);

} // namespace vigine::crypto
