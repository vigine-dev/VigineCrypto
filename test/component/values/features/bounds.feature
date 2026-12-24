Feature: The library says nothing sooner than something weak

  @Req:REQ_CRYPTO_values_008 @TC:CRYPTO_values_0014
  Scenario Outline: No key is derived from <what>
    When a key of <length> bytes is derived from the secret "<secret>"
    Then no key is given

    Examples:
      | what                              | length | secret |
      | no secret                         | 32     |        |
      | a secret for more than 8160 bytes | 8161   | 0b*22  |
      | a secret for no bytes             | 0      | 0b*22  |

  @Req:REQ_CRYPTO_values_008 @TC:CRYPTO_values_0015
  Scenario: The longest key of one secret is derived whole
    When a key of 8160 bytes is derived from the secret "0b*22"
    Then the key is the one Python derives

  @Req:REQ_CRYPTO_uses_008 @TC:CRYPTO_values_0016
  Scenario: Every byte of a buffer is drawn anew each time
    When 40 buffers of 48 zero bytes are filled at random
    Then no two of them are alike
    And no place in them is left as it was
