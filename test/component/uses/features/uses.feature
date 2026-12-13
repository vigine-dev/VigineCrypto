Feature: VigineCrypto as the engine uses it

  @Req:REQ_CRYPTO_uses_001 @TC:CRYPTO_uses_0001
  Scenario: A signing key signs, verifies, and comes back from its own secret
    Given the uses program of the build
    When it runs "sign"
    Then it says "verified" is true
    And it says "other_refused" is true
    And it says "restored_same_key" is true
    And it says "restored_signs" is true
    And it says "signature_size" is 64

  @Req:REQ_CRYPTO_uses_002 @TC:CRYPTO_uses_0002
  Scenario: The one-shot hash and the streaming hasher agree
    Given the uses program of the build
    When it runs "hash"
    Then it says "size" is 32
    And it says "streamed_same" is true
    And it says "other_differs" is true

  @Req:REQ_CRYPTO_uses_003 @TC:CRYPTO_uses_0003
  Scenario: A key derived by HKDF-SHA256 has the asked length and depends on its info
    Given the uses program of the build
    When it runs "derive"
    Then it says "size" is 42
    And it says "repeatable" is true
    And it says "info_parts" is true

  @Req:REQ_CRYPTO_uses_004 @TC:CRYPTO_uses_0004
  Scenario: A sealed secret opens with its key and its name, and nothing else opens it
    Given the uses program of the build
    When it runs "seal"
    Then it says "opened" is true
    And it says "tamper_refused" is true
    And it says "other_aad_refused" is true
    And it says "cipher_round_trip" is true
    And it says "tag_size" is 16

  @Req:REQ_CRYPTO_uses_005 @TC:CRYPTO_uses_0005
  Scenario: Two agreement keys reach one shared secret, and a key comes back from its scalar
    Given the uses program of the build
    When it runs "agree"
    Then it says "agreed" is true
    And it says "restored_same_key" is true

  @Req:REQ_CRYPTO_uses_006 @TC:CRYPTO_uses_0006
  Scenario: A secret encapsulated for an ML-KEM key opens to the same secret
    Given the uses program of the build
    When it runs "encapsulate"
    Then it says "shared" is true
    And it says "public_size" is 1184
    And it says "ciphertext_size" is 1088

  @Req:REQ_CRYPTO_uses_007 @TC:CRYPTO_uses_0007
  Scenario: Two machines pairing by the same code agree, by another code they do not
    Given the uses program of the build
    When it runs "pair"
    Then it says "same_code_agrees" is true
    And it says "other_code_differs" is true

  @Req:REQ_CRYPTO_uses_008 @TC:CRYPTO_uses_0008
  Scenario: Two draws of random bytes differ
    Given the uses program of the build
    When it runs "random"
    Then it says "differ" is true
