Feature: The library gives the bytes its standards publish, so another implementation of them takes what it made

  @Req:REQ_CRYPTO_values_001 @TC:CRYPTO_values_0001
  Scenario: A message is signed as RFC 8032 signs it, and the published signature holds
    When the library is asked to "sign"
      | seed    | 4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb |
      | message | 72                                                               |
    Then it gives
      | public    | 3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c |
      | signature | 92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da |
      | signature | 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00 |
    When the library is asked to "verify"
      | public    | d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a |
      | message   | -                                                                |
      | signature | e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155 |
      | signature | 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b |
    Then it gives
      | signature | holds |

  @Req:REQ_CRYPTO_values_001 @TC:CRYPTO_values_0002
  Scenario: Two sides of RFC 7748 agree on the published secret
    When the library is asked to "agree"
      | own secret | 77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a |
      | their key  | de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f |
    Then it gives
      | public | 8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a |
      | secret | 4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742 |

  @Req:REQ_CRYPTO_values_001 @TC:CRYPTO_values_0003
  Scenario: A key is derived as RFC 5869 derives it
    When the library is asked to "derive"
      | secret | 0b*22                      |
      | salt   | 000102030405060708090a0b0c |
      | use    | f0f1f2f3f4f5f6f7f8f9       |
      | length | 42                         |
    Then it gives
      | key | 3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865 |

  @Req:REQ_CRYPTO_values_001 @TC:CRYPTO_values_0004
  Scenario: A text is sealed as the vectors of AES-256-GCM seal it, and the published seal opens
    When the library is asked to "seal"
      | key       | feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308 |
      | nonce     | cafebabefacedbaddecaf888                                         |
      | plaintext | d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72 |
      | plaintext | 1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39         |
      | beside it | feedfacedeadbeeffeedfacedeadbeefabaddad2                         |
    Then it gives
      | ciphertext | 522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa |
      | ciphertext | 8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662         |
      | tag        | 76fc6ece0f4e1768cddf8853bb2d551b                                 |
    When the library is asked to "open"
      | key        | 00*32                            |
      | nonce      | 00*12                            |
      | ciphertext | cea7403d4d606b6e074ec5d3baf39d18 |
      | beside it  | -                                |
      | tag        | d0d1c8a799996bf0265b98b5d48ab919 |
    Then it gives
      | plaintext | 00*16 |

  @Req:REQ_CRYPTO_values_001 @TC:CRYPTO_values_0005
  Scenario Outline: <count> bytes hash as the vectors of BLAKE3 say
    When the library hashes <count> bytes counted from 0 to 250 and again
    Then the hash is "<hash>"

    Examples:
      | count | hash                                                             |
      | 0     | af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 |
      | 1     | 2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 |
      | 1024  | 42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7 |
      | 1025  | d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444 |

  @Req:REQ_CRYPTO_values_001 @TC:CRYPTO_values_0006
  Scenario: A side of a pairing sends and confirms what RFC 9382 publishes
    When the library is asked to "pair"
      | role        | A                                                                |
      | password    | 2ee57912099d31560b3a44b1184b9b4866e904c49d12ac5042c97dca461b1a5f |
      | A is        | 736572766572                                                     |
      | B is        | 636c69656e74                                                     |
      | own scalar  | 43dd0fd7215bdcb482879fca3220c6a968e66d70b1356cac18bb26c84a78d729 |
      | their share | 0406557e482bd03097ad0cbaa5df82115460d951e3451962f1eaf4367a420676 |
      | their share | d09857ccbc522686c83d1852abfa8ed6e4a1155cf8f1543ceca528afb591a1e0 |
      | their share | b7                                                               |
    Then it gives
      | share          | 04a56fa807caaa53a4d28dbb9853b9815c61a411118a6fe516a8798434751470 |
      | share          | f9010153ac33d0d5f2047ffdb1a3e42c9b4e6be662766e1eeb4116988ede5f91 |
      | share          | 2c                                                               |
      | key            | 0e0672dc86f8e45565d338b0540abe69                                 |
      | confirmation-a | 58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0 |
      | confirmation-b | d3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b |
